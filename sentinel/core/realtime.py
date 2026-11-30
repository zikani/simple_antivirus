"""Real-time filesystem event adapter backed by bounded queue & SentinelEngine."""

from __future__ import annotations

import logging
import os
import queue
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
    file stability checks, tracked watch handles, and SentinelEngine scanning.
    """

    threat_detected = pyqtSignal(ThreatItem)
    protection_status_changed = pyqtSignal(bool)
    monitoring_error = pyqtSignal(str)

    def __init__(
        self,
        settings: Optional[SettingsStore] = None,
        logger: Optional[ActivityLogger] = None,
        quarantine: Optional[QuarantineManager] = None,
        *,
        queue_maxsize: int = 256,
        debounce_seconds: float = 0.25,
    ):
        super().__init__()
        self.settings = settings or SettingsStore()
        self.logger = logger or ActivityLogger(None)
        self.quarantine = quarantine or QuarantineManager(None)

        self.signature_db = SignatureDatabase()
        self.signature_checker = SignatureChecker(self.signature_db)
        self._engine = SentinelEngine.default()

        self._enabled = False
        self._observer: Optional[Observer] = Observer()
        self._event_handler = RealTimeEventHandler(self)
        self._watched_paths: set[Path] = set()
        self._watches: dict[Path, Any] = {}
        self._lock = threading.Lock()
        self._scanned_files: set = set()
        self._recent_events: dict[Path, float] = {}

        self._queue_maxsize = max(8, int(queue_maxsize))
        self._debounce_seconds = max(0.0, float(debounce_seconds))
        self._event_queue: queue.Queue[Optional[Path]] = queue.Queue(maxsize=self._queue_maxsize)
        self._worker_stop = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

        self._dropped_events = 0
        self._monitoring_errors = 0
        self._last_error: Optional[str] = None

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

    def enable(self) -> bool:
        """Enable real-time protection and background event worker."""
        if self._enabled:
            return True

        try:
            if self._observer is None or not self._observer.is_alive():
                self._observer = Observer()
            self._event_queue = queue.Queue(maxsize=self._queue_maxsize)
            self._start_worker()
            self._observer.start()

            user_profile = Path.home()
            watch_dirs = [
                user_profile / "Downloads",
                user_profile / "Desktop",
                user_profile / "Documents",
                user_profile / "AppData" / "Local" / "Temp",
            ]
            tmp_dir = Path(tempfile.gettempdir())
            if str(tmp_dir) != "/tmp":
                watch_dirs.append(tmp_dir)

            for watch_dir in watch_dirs:
                if watch_dir.exists():
                    self._watch_directory(watch_dir)

            self._enabled = True
            self.protection_status_changed.emit(True)
            return True
        except Exception as exc:
            self._record_error(f"Failed enabling real-time protection: {exc}")
            self._stop_worker()
            try:
                if self._observer:
                    self._observer.stop()
            except Exception:
                pass
            return False

    def disable(self) -> bool:
        """Disable real-time protection and shut down worker and watchdog cleanly."""
        if not self._enabled:
            return True

        try:
            self._stop_worker()
            if self._observer:
                self._observer.stop()
                self._observer.join(timeout=5)
            self._watches.clear()
            self._watched_paths.clear()
            self._enabled = False
            self.protection_status_changed.emit(False)
            return True
        except Exception as exc:
            self._record_error(f"Failed stopping real-time protection: {exc}")
            self._enabled = False
            return False

    def is_enabled(self) -> bool:
        return self._enabled

    def _watch_directory(self, path: Path) -> bool:
        try:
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
        if path.exists() and path.is_dir():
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
            logger.warning("Real-time event queue full; dropped event for %s", file_path)

    def _wait_for_stability(self, file_path: Path, timeout: float = 0.25) -> bool:
        """Wait briefly for in-progress file writes to stabilize before scanning."""
        deadline = time.monotonic() + timeout
        prev_size = -1
        while time.monotonic() < deadline:
            if self._worker_stop.is_set():
                return False
            try:
                cur_size = file_path.stat().st_size
            except OSError:
                return False
            if cur_size == prev_size:
                return True
            prev_size = cur_size
            time.sleep(0.05)
        return file_path.exists()

    def _worker_loop(self) -> None:
        while not self._worker_stop.is_set():
            try:
                target = self._event_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if target is None or self._worker_stop.is_set():
                break

            try:
                if not self._wait_for_stability(target):
                    continue
                if not self._should_scan_file(target):
                    continue

                try:
                    file_key = (str(target), target.stat().st_mtime_ns)
                except OSError:
                    continue

                with self._lock:
                    if file_key in self._scanned_files:
                        continue

                threat = self._scan_file(target)

                with self._lock:
                    self._scanned_files.add(file_key)
                    if len(self._scanned_files) > 1000:
                        self._scanned_files = set(list(self._scanned_files)[500:])

                if threat is not None:
                    self.threat_detected.emit(threat)
            except Exception as exc:
                self._record_error(f"Worker error processing {target}: {exc}")

    def _should_scan_file(self, file_path: Path) -> bool:
        if not file_path.exists():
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
            ".vbs", ".js", ".jar", ".msi", ".scr", ".com",
        }
        if ext in high_priority_exts:
            return True

        max_mb = self.settings.max_file_size_mb
        try:
            size_mb = file_path.stat().st_size / (1024 * 1024)
            if size_mb > max_mb and not self.settings.scan_large_files:
                return False
        except OSError:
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
        if not file_path.exists():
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

    def get_statistics(self) -> dict:
        return {
            "enabled": self._enabled,
            "watched_paths": len(self._watched_paths),
            "watched_paths_list": [str(p) for p in self._watched_paths],
            "recently_scanned": len(self._scanned_files),
            "queue_size": self._event_queue.qsize(),
            "queue_maxsize": self._queue_maxsize,
            "dropped_events": self._dropped_events,
            "monitoring_errors": self._monitoring_errors,
            "last_error": self._last_error,
        }
