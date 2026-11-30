"""Real-time filesystem event adapter backed by bounded queue & SentinelEngine."""

from __future__ import annotations

from enum import Enum
import logging
import os
import queue
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional

from PyQt6.QtCore import QObject, pyqtSignal
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel.core.logger import ActivityLogger
from sentinel.core.models import ThreatItem, ThreatType
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.settings import SettingsStore
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker
from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import FileOutcome, Verdict
from sentinel.engine.scanning.traversal import is_path_excluded, normalize_path
from sentinel.engine.verdict import VerdictPolicy
from sentinel.utils.paths import app_data_dir, quarantine_dir

logger = logging.getLogger("sentinel.core.realtime")


class ProtectionHealth(str, Enum):
    """Explicit operational state of RealTimeProtection."""

    STOPPED = "stopped"
    ACTIVE = "active"
    DEGRADED = "degraded"
    ERROR = "error"


class RealTimeEventHandler(FileSystemEventHandler):
    """Thin watchdog callback forwarding events without performing heavy scans inline."""

    def __init__(self, protection_engine: "RealTimeProtection"):
        super().__init__()
        self.protection = protection_engine

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.protection._handle_file_event(Path(event.src_path), "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.protection._handle_file_event(Path(event.src_path), "modified")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.protection._handle_file_event(Path(event.dest_path), "moved")


class RealTimeProtection(QObject):
    """
    Event-driven real-time file monitor using debounced, lock-free bounded worker queues,
    file stability checks, tracked watch handles, watchdog health recovery,
    dropped-event reconciliation, and SentinelEngine scanning.
    """

    threat_detected = pyqtSignal(ThreatItem)
    protection_status_changed = pyqtSignal(bool)
    monitoring_error = pyqtSignal(str)
    health_changed = pyqtSignal(str)

    def __init__(
        self,
        settings: Optional[SettingsStore] = None,
        logger: Optional[ActivityLogger] = None,
        quarantine: Optional[QuarantineManager] = None,
        *,
        queue_maxsize: int = 256,
        debounce_seconds: float = 0.25,
        watchdog_interval: float = 1.0,
        startup_reconcile: bool = True,
    ):
        super().__init__()
        self.settings = settings or SettingsStore()
        self.logger = logger or ActivityLogger(None)
        self.quarantine = quarantine or QuarantineManager(None)

        self.signature_db = SignatureDatabase()
        self.signature_checker = SignatureChecker(self.signature_db)
        self._engine = SentinelEngine.default()

        self._enabled = False
        self._health = ProtectionHealth.STOPPED
        self._health_reasons: list[str] = []
        self._observer: Optional[Observer] = Observer()
        self._event_handler = RealTimeEventHandler(self)
        self._watched_paths: set[Path] = set()
        self._watches: dict[Path, Any] = {}
        self._lock = threading.Lock()
        self._scanned_files: set[tuple[str, int, int, int, int]] = set()
        self._recent_events: dict[Path, float] = {}

        self._queue_maxsize = max(8, int(queue_maxsize))
        self._debounce_seconds = max(0.0, float(debounce_seconds))
        self._watchdog_interval = max(0.1, float(watchdog_interval))
        self._startup_reconcile_enabled = bool(startup_reconcile)
        self._event_queue: queue.Queue[Optional[Path]] = queue.Queue(maxsize=self._queue_maxsize)
        self._worker_stop = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._watchdog_stop = threading.Event()
        self._watchdog_thread: Optional[threading.Thread] = None
        self._startup_thread: Optional[threading.Thread] = None

        self._dirty_dirs: set[Path] = set()
        self._max_dirty_dirs = 256
        self._dropped_events = 0
        self._unrecovered_drops = 0
        self._dropped_recoveries = 0
        self._startup_reconciled_files = 0
        self._monitoring_errors = 0
        self._last_error: Optional[str] = None
        self._restarts_attempted = 0

    def _compute_health(self) -> tuple[ProtectionHealth, list[str]]:
        if not self._enabled:
            if self._health == ProtectionHealth.ERROR and self._last_error:
                return ProtectionHealth.ERROR, ["startup_failure"]
            return ProtectionHealth.STOPPED, []

        reasons: list[str] = []
        observer_alive = bool(self._observer and self._observer.is_alive())
        worker_alive = bool(self._worker_thread and self._worker_thread.is_alive())

        if not observer_alive:
            reasons.append("observer_not_alive")
        if not worker_alive:
            reasons.append("worker_not_alive")
        if self._unrecovered_drops > 0:
            reasons.append("event_queue_overflow")
        if self._dirty_dirs:
            reasons.append("pending_dirty_dir_recovery")
        if self._monitoring_errors > 0:
            reasons.append("monitoring_errors")

        if not observer_alive and not worker_alive:
            return ProtectionHealth.ERROR, reasons
        if reasons:
            return ProtectionHealth.DEGRADED, reasons
        return ProtectionHealth.ACTIVE, []

    def _update_health(self, *, emit: bool = True) -> ProtectionHealth:
        new_state, reasons = self._compute_health()
        changed = new_state != self._health
        self._health = new_state
        self._health_reasons = reasons
        if changed and emit:
            self.health_changed.emit(new_state.value)
        return new_state

    def _start_worker(self) -> None:
        self._worker_stop.clear()
        if self._worker_thread is None or not self._worker_thread.is_alive():
            self._worker_thread = threading.Thread(
                target=self._worker_loop, name="sentinel-realtime-worker", daemon=True
            )
            self._worker_thread.start()

    def _stop_worker(self) -> None:
        self._worker_stop.set()
        try:
            self._event_queue.put_nowait(None)
        except queue.Full:
            try:
                self._event_queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self._event_queue.put_nowait(None)
            except queue.Full:
                pass
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=3.0)
        self._worker_thread = None

    def _start_watchdog(self) -> None:
        self._watchdog_stop.clear()
        if self._watchdog_thread is None or not self._watchdog_thread.is_alive():
            self._watchdog_thread = threading.Thread(
                target=self._watchdog_loop, name="sentinel-realtime-watchdog", daemon=True
            )
            self._watchdog_thread.start()

    def _stop_watchdog(self) -> None:
        self._watchdog_stop.set()
        if self._watchdog_thread and self._watchdog_thread.is_alive():
            self._watchdog_thread.join(timeout=2.0)
        self._watchdog_thread = None

    def _watchdog_loop(self) -> None:
        while not self._watchdog_stop.wait(self._watchdog_interval):
            if not self._enabled:
                continue

            worker_dead = self._worker_thread is None or not self._worker_thread.is_alive()
            observer_dead = self._observer is None or not self._observer.is_alive()

            if worker_dead and not self._worker_stop.is_set():
                self._restarts_attempted += 1
                self._record_error("Real-time worker thread stopped unexpectedly; restarting")
                try:
                    self._start_worker()
                except Exception as exc:
                    self._record_error(f"Worker restart failed: {exc}")

            if observer_dead:
                self._restarts_attempted += 1
                self._record_error("Filesystem observer stopped unexpectedly; recovering watches")
                try:
                    paths_to_restore = list(self._watched_paths)
                    self._watches.clear()
                    self._watched_paths.clear()
                    self._observer = Observer()
                    self._observer.start()
                    for p in paths_to_restore:
                        if p.exists():
                            self._watch_directory(p)
                except Exception as exc:
                    self._record_error(f"Observer recovery failed: {exc}")

            self._update_health()

    def _default_watch_directories(self) -> list[Path]:
        user_profile = Path.home()
        watch_dirs = [
            user_profile / "Downloads",
            user_profile / "Desktop",
            user_profile / "Documents",
            user_profile / "AppData" / "Local" / "Temp",
            (
                user_profile
                / "AppData"
                / "Roaming"
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup"
            ),
            user_profile / ".config" / "autostart",
        ]

        if sys.platform == "win32":
            public_root = os.environ.get("PUBLIC")
            if public_root:
                watch_dirs.append(Path(public_root) / "Desktop")
            program_data = os.environ.get("ProgramData")
            if program_data:
                watch_dirs.append(
                    Path(program_data)
                    / "Microsoft"
                    / "Windows"
                    / "Start Menu"
                    / "Programs"
                    / "Startup"
                )
            tmp_dir = Path(tempfile.gettempdir())
            if tmp_dir != Path("/"):
                watch_dirs.append(tmp_dir)
        else:
            tmp_dir = Path(tempfile.gettempdir())
            if tmp_dir.name != "tmp":
                watch_dirs.append(tmp_dir)

        extra_watched = getattr(self.settings, "watched_folders", None)
        if callable(extra_watched):
            extra_watched = extra_watched()
        if isinstance(extra_watched, (list, tuple, set)):
            for raw_dir in extra_watched:
                if raw_dir:
                    watch_dirs.append(Path(raw_dir))

        deduped: list[Path] = []
        seen: set[Path] = set()
        for candidate in watch_dirs:
            try:
                norm = normalize_path(candidate)
            except OSError:
                continue
            if norm not in seen:
                seen.add(norm)
                deduped.append(candidate)
        return deduped

    def enable(self) -> bool:
        """Enable real-time protection, watchdog monitoring, and background event worker."""
        if self._enabled:
            return True

        try:
            if self._observer is None or not self._observer.is_alive():
                self._observer = Observer()
            self._event_queue = queue.Queue(maxsize=self._queue_maxsize)
            self._start_worker()
            self._observer.start()

            for watch_dir in self._default_watch_directories():
                if watch_dir.exists() and not watch_dir.is_symlink():
                    self._watch_directory(watch_dir)

            self._enabled = True
            self._start_watchdog()
            self._update_health()
            if self._startup_reconcile_enabled and self._watched_paths:
                self._startup_thread = threading.Thread(
                    target=self._run_startup_reconcile_async,
                    name="sentinel-realtime-startup-reconcile",
                    daemon=True,
                )
                self._startup_thread.start()

            self.protection_status_changed.emit(True)
            return True
        except Exception as exc:
            self._enabled = False
            self._health = ProtectionHealth.ERROR
            self._record_error(f"Failed enabling real-time protection: {exc}")
            self._stop_watchdog()
            self._stop_worker()
            try:
                if self._observer:
                    self._observer.stop()
            except Exception:
                pass
            self.health_changed.emit(ProtectionHealth.ERROR.value)
            return False

    def _run_startup_reconcile_async(self) -> None:
        try:
            self.reconcile_startup(max_files=250, recent_seconds=3600.0)
        except Exception as exc:
            logger.debug("Startup reconciliation ended early: %s", exc)

    def disable(self) -> bool:
        """Disable real-time protection and shut down worker, watchdog, and observer cleanly."""
        if not self._enabled:
            return True

        try:
            self._stop_watchdog()
            self._stop_worker()
            if self._startup_thread and self._startup_thread.is_alive():
                self._startup_thread.join(timeout=1.0)
            self._startup_thread = None

            if self._observer:
                self._observer.stop()
                self._observer.join(timeout=5)
            self._watches.clear()
            self._watched_paths.clear()
            self._enabled = False
            self._update_health()
            self.protection_status_changed.emit(False)
            return True
        except Exception as exc:
            self._record_error(f"Failed stopping real-time protection: {exc}")
            self._enabled = False
            self._update_health()
            return False

    def is_enabled(self) -> bool:
        return self._enabled

    def _watch_directory(self, path: Path) -> bool:
        try:
            if path.is_symlink():
                return False
            if path not in self._watched_paths and self._observer is not None:
                watch = self._observer.schedule(self._event_handler, str(path), recursive=True)
                self._watched_paths.add(path)
                self._watches[path] = watch
                return True
        except Exception as exc:
            self._record_error(f"Failed watching directory {path}: {exc}")
        return False

    def _unwatch_directory(self, path: Path) -> bool:
        try:
            if path in self._watched_paths:
                watch = self._watches.pop(path, None)
                if watch is not None and self._observer is not None:
                    self._observer.unschedule(watch)
                self._watched_paths.discard(path)
                return True
        except Exception as exc:
            self._record_error(f"Failed unwatching directory {path}: {exc}")
        return False

    def add_watch_path(self, path: Path) -> bool:
        if not self._enabled:
            return False
        if path.exists() and path.is_dir() and not path.is_symlink():
            return self._watch_directory(path)
        return False

    def remove_watch_path(self, path: Path) -> bool:
        return self._unwatch_directory(path)

    def get_watched_paths(self) -> list[Path]:
        return list(self._watched_paths)

    def _record_error(self, message: str) -> None:
        self._monitoring_errors += 1
        self._last_error = message
        logger.warning(message)
        self._update_health()
        self.monitoring_error.emit(message)

    def _is_internal_sentinel_artifact(self, file_path: Path) -> bool:
        """Never scan Sentinel's own database, cache, logs, or quarantine artifacts."""
        try:
            q_dir = normalize_path(quarantine_dir())
            data_dir = normalize_path(app_data_dir())
            internal_targets = [
                q_dir,
                data_dir / "sentinel.db",
                data_dir / "signatures.db",
                data_dir / "core_definitions.db",
                data_dir / "scan_cache.db",
                data_dir / "definitions_lkg",
                data_dir / "config.json",
            ]
            if is_path_excluded(file_path, internal_targets):
                return True
        except Exception:
            pass
        return False

    @staticmethod
    def _stat_regular_identity(file_path: Path) -> Optional[tuple[str, int, int, int, int]]:
        """Capture non-symlink regular file identity tuple: (path, dev, ino, size, mtime_ns)."""
        try:
            st = os.lstat(file_path)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        return (str(file_path), int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns))

    def _handle_file_event(self, file_path: Path, event_type: str) -> None:
        """Fast lock-protected debounce & enqueue (never scans while holding global lock!)."""
        if self._is_internal_sentinel_artifact(file_path):
            return

        now = time.monotonic()
        with self._lock:
            last = self._recent_events.get(file_path)
            if last is not None and (now - last) < self._debounce_seconds:
                return
            self._recent_events[file_path] = now
            if len(self._recent_events) > 2048:
                cutoff = now - max(self._debounce_seconds * 4, 2.0)
                self._recent_events = {
                    p: ts for p, ts in self._recent_events.items() if ts >= cutoff
                }

        try:
            self._event_queue.put_nowait(file_path)
        except queue.Full:
            self._dropped_events += 1
            self._unrecovered_drops += 1
            parent_dir = file_path.parent
            with self._lock:
                if len(self._dirty_dirs) < self._max_dirty_dirs:
                    self._dirty_dirs.add(parent_dir)
            self._update_health()
            logger.warning("Real-time event queue full; queued parent recovery for %s", file_path)

    def _wait_for_stability(self, file_path: Path, timeout: float = 0.25) -> bool:
        """Wait briefly for in-progress regular file writes to stabilize before scanning."""
        deadline = time.monotonic() + timeout
        prev_size = -1
        while time.monotonic() < deadline:
            if self._worker_stop.is_set():
                return False
            try:
                st = os.lstat(file_path)
            except OSError:
                return False
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return False
            cur_size = st.st_size
            if cur_size == prev_size:
                return True
            prev_size = cur_size
            time.sleep(0.05)
        return self._stat_regular_identity(file_path) is not None

    def _scan_with_identity_validation(self, target: Path) -> Optional[ThreatItem]:
        """Validate pre/post file identity across scan to reject symlinks and detect mutations."""
        if not self._should_scan_file(target):
            return None

        pre_identity = self._stat_regular_identity(target)
        if pre_identity is None:
            return None

        with self._lock:
            if pre_identity in self._scanned_files:
                return None

        threat = self._scan_file(target)
        post_identity = self._stat_regular_identity(target)

        # Only cache scanned identity if the regular file did not mutate mid-scan.
        if post_identity == pre_identity:
            with self._lock:
                self._scanned_files.add(pre_identity)
                if len(self._scanned_files) > 1000:
                    self._scanned_files = set(list(self._scanned_files)[500:])
        elif post_identity is not None and threat is None:
            try:
                self._event_queue.put_nowait(target)
            except queue.Full:
                with self._lock:
                    if len(self._dirty_dirs) < self._max_dirty_dirs:
                        self._dirty_dirs.add(target.parent)

        if threat is not None:
            self.threat_detected.emit(threat)
        return threat

    def reconcile_dirty_directories(self, max_files_per_dir: int = 128) -> int:
        """Sweep parent directories of overflow-dropped events so no event loss stays silent."""
        with self._lock:
            dirs = list(self._dirty_dirs)
            self._dirty_dirs.clear()

        recovered = 0
        for d in dirs:
            if not d.exists() or d.is_symlink() or not d.is_dir():
                continue
            count_in_dir = 0
            try:
                with os.scandir(d) as it:
                    for entry in it:
                        if count_in_dir >= max_files_per_dir:
                            break
                        if entry.is_symlink():
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        p = Path(entry.path)
                        if self._is_internal_sentinel_artifact(p):
                            continue
                        count_in_dir += 1
                        recovered += 1
                        self._scan_with_identity_validation(p)
            except OSError as exc:
                self._record_error(f"Dirty directory reconciliation failed for {d}: {exc}")

        self._dropped_recoveries += recovered
        with self._lock:
            if not self._dirty_dirs:
                self._unrecovered_drops = 0
        self._update_health()
        return recovered

    def reconcile_startup(
        self,
        *,
        max_files: int = 500,
        recent_seconds: float = 3600.0,
        dirs: Optional[list[Path]] = None,
    ) -> int:
        """Bounded sweep of recently modified files in watched folders after startup."""
        targets = list(dirs) if dirs is not None else list(self._watched_paths)
        now_wall = time.time()
        scanned_count = 0

        for root_dir in targets:
            if self._worker_stop.is_set() or scanned_count >= max_files:
                break
            if not root_dir.exists() or root_dir.is_symlink() or not root_dir.is_dir():
                continue
            stack: list[tuple[Path, int]] = [(root_dir, 0)]
            while stack and scanned_count < max_files and not self._worker_stop.is_set():
                cur_dir, depth = stack.pop()
                subdirs: list[Path] = []
                try:
                    with os.scandir(cur_dir) as it:
                        for entry in it:
                            if scanned_count >= max_files or self._worker_stop.is_set():
                                break
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if depth < 2:
                                    subdirs.append(Path(entry.path))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            p = Path(entry.path)
                            if self._is_internal_sentinel_artifact(p):
                                continue
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if recent_seconds > 0 and (now_wall - st.st_mtime) > recent_seconds:
                                continue
                            scanned_count += 1
                            self._scan_with_identity_validation(p)
                except OSError as exc:
                    logger.debug("Startup reconciliation skipped %s: %s", cur_dir, exc)
                    continue
                for sd in subdirs:
                    stack.append((sd, depth + 1))

        self._startup_reconciled_files += scanned_count
        return scanned_count

    def _worker_loop(self) -> None:
        while not self._worker_stop.is_set():
            try:
                target = self._event_queue.get(timeout=0.1)
            except queue.Empty:
                if self._dirty_dirs:
                    self.reconcile_dirty_directories()
                continue
            if target is None or self._worker_stop.is_set():
                break

            try:
                if not self._wait_for_stability(target):
                    continue
                self._scan_with_identity_validation(target)
            except Exception as exc:
                self._record_error(f"Worker error processing {target}: {exc}")

    def _should_scan_file(self, file_path: Path) -> bool:
        try:
            st = os.lstat(file_path)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False

        ext = file_path.suffix.lower()
        if ext in {".db", ".db-journal", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".lock"}:
            return False

        if ext and ext in set(self.settings.excluded_extensions):
            return False

        excluded_roots = [normalize_path(p) for p in self.settings.excluded_folders if p]
        if excluded_roots and is_path_excluded(file_path, excluded_roots):
            return False

        high_priority_exts = {
            ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1",
            ".vbs", ".vbe", ".js", ".jse", ".wsh", ".sct",
            ".jar", ".msi", ".scr", ".com",
        }
        if ext in high_priority_exts:
            return True

        max_mb = self.settings.max_file_size_mb
        size_mb = st.st_size / (1024 * 1024)
        if size_mb > max_mb and not self.settings.scan_large_files:
            return False

        return True

    def _scan_file(self, file_path: Path) -> Optional[ThreatItem]:
        """Scan a single file through SentinelEngine and fallback compatibility rules."""
        try:
            res = self._engine.scan_file(
                file_path,
                use_cache=False,
                yara_enabled=self.settings.yara_enabled,
            )
            if res.status in (FileOutcome.TEST_ARTIFACT,) or res.verdict == Verdict.TEST_ARTIFACT:
                threat = ThreatItem(
                    path=str(file_path),
                    threat_type=ThreatType.TEST,
                    reason=res.reason or "EICAR test artifact detected",
                    severity="low",
                )
            elif res.status == FileOutcome.MALICIOUS or res.verdict == Verdict.MALICIOUS:
                threat = ThreatItem(
                    path=str(file_path),
                    threat_type=ThreatType.KNOWN,
                    reason=res.reason or "Verified threat signature",
                    severity="high",
                )
            elif res.status == FileOutcome.SUSPICIOUS or res.verdict == Verdict.SUSPICIOUS:
                threat = ThreatItem(
                    path=str(file_path),
                    threat_type=ThreatType.SUSPICIOUS,
                    reason=res.reason or "Suspicious static indicators",
                    severity="medium",
                )
            elif res.status == FileOutcome.ERROR:
                self._record_error(
                    f"Real-time inspection incomplete for {file_path}: {res.error_message or 'detector error'}"
                )
                return None
            else:
                return None

            if self.quarantine and self.quarantine.db:
                self.quarantine.db.increment_stat("threats_blocked", 1)

            if (
                self.settings.auto_quarantine
                and VerdictPolicy.is_auto_quarantine_allowed(res)
                and self.quarantine
                and self.quarantine.db
            ):
                record = self.quarantine.quarantine(
                    file_path, threat.threat_type.value, threat.reason
                )
                if record:
                    threat.action = "quarantined"
                    if self.logger and self.logger.db:
                        self.logger.log_threat_quarantined(file_path.name)

            if self.logger and self.logger.db:
                self.logger.log_threat_found(str(file_path), threat.threat_type.value)

            return threat
        except FileNotFoundError:
            return None
        except OSError as exc:
            logger.debug("Real-time scan skipped transient file %s: %s", file_path, exc)
            return None
        except Exception as exc:
            self._record_error(f"Unexpected real-time scan failure for {file_path}: {exc}")
            return None

    def scan_file_now(self, file_path: Path) -> Optional[ThreatItem]:
        if self._stat_regular_identity(file_path) is None:
            return None
        return self._scan_file(file_path)

    def reload_definitions(self) -> str:
        """Hot-reload core engine detectors, legacy definitions, and scanned-file caches."""
        self._engine.reload_definitions()
        self.signature_db.sync_with_definition_store(self._engine.definition_store)
        self.signature_checker.clear_cache()
        with self._lock:
            self._scanned_files.clear()
        return self._engine.definition_store.version

    def get_health(self) -> dict[str, Any]:
        """Return explicit real-time protection health state and diagnostics."""
        state, reasons = self._compute_health()
        return {
            "state": state.value,
            "enabled": self._enabled,
            "observer_alive": bool(self._observer and self._observer.is_alive()),
            "worker_alive": bool(self._worker_thread and self._worker_thread.is_alive()),
            "watched_paths": len(self._watched_paths),
            "dirty_dirs_pending": len(self._dirty_dirs),
            "dropped_events": self._dropped_events,
            "unrecovered_drops": self._unrecovered_drops,
            "dropped_recoveries": self._dropped_recoveries,
            "startup_reconciled_files": self._startup_reconciled_files,
            "monitoring_errors": self._monitoring_errors,
            "restarts_attempted": self._restarts_attempted,
            "last_error": self._last_error,
            "reasons": reasons,
        }

    def get_statistics(self) -> dict[str, Any]:
        health = self.get_health()
        return {
            "enabled": self._enabled,
            "health_state": health["state"],
            "watched_paths": len(self._watched_paths),
            "watched_paths_list": [str(p) for p in self._watched_paths],
            "recently_scanned": len(self._scanned_files),
            "queue_size": self._event_queue.qsize(),
            "queue_maxsize": self._queue_maxsize,
            "dropped_events": self._dropped_events,
            "dirty_dirs_pending": health["dirty_dirs_pending"],
            "dropped_recoveries": self._dropped_recoveries,
            "startup_reconciled_files": self._startup_reconciled_files,
            "monitoring_errors": self._monitoring_errors,
            "last_error": self._last_error,
        }

