"""Headless real-time filesystem monitoring engine with persistent recovery.

Decoupled from PyQt6, sentinel.ui, and sentinel.core so CLI, service, and tests
can run real-time file monitoring, debouncing, overflow recovery, watchdog
supervision, and startup reconciliation without loading Qt.
"""

from __future__ import annotations

import logging
import os
import queue
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel.engine.behavioral import FileActivityEvent
from sentinel.engine.monitoring.recovery_store import (
    PersistentRecoveryStore,
    ProtectionHealth,
    StartupReconcileStatus,
)
from sentinel.engine.scanning.traversal import normalize_path

logger = logging.getLogger("sentinel.engine.monitoring.realtime_monitor")


class RealTimeEventHandler(FileSystemEventHandler):
    """Thin watchdog callback forwarding events without performing heavy scans inline."""

    def __init__(self, protection_engine: Any):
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


class RealTimeMonitorEngine:
    """
    Event-driven real-time file monitor using debounced, bounded worker queues,
    persistent dropped-event recovery jobs with continuation and generation fencing,
    truthful startup reconciliation & coverage reporting, and pluggable callbacks.
    """

    def __init__(
        self,
        *,
        recovery_db_path: Path,
        queue_maxsize: int = 256,
        debounce_seconds: float = 0.25,
        watchdog_interval: float = 1.0,
        startup_reconcile: bool = True,
        behavioral_monitoring: bool = True,
        behavioral_monitor: Optional[Any] = None,
        usb_monitor: Optional[Any] = None,
        native_probe: Optional[Callable[[], dict[str, Any]]] = None,
        default_native_audit_provider: Optional[Callable[[], dict[str, Any]]] = None,
        scan_file: Optional[Callable[[Path], Any]] = None,
        should_scan_file: Optional[Callable[[Path], bool]] = None,
        internal_artifact_checker: Optional[Callable[[Path], bool]] = None,
        remediation_ready_checker: Optional[Callable[[], tuple[bool, Optional[str]]]] = None,
        engine_subsystems_provider: Optional[Callable[[], dict[str, Any]]] = None,
        extra_watched_folders_provider: Optional[Callable[[], list[Path]]] = None,
        on_threat: Optional[Callable[[Any], None]] = None,
        on_status_changed: Optional[Callable[[bool], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        on_health_changed: Optional[Callable[[str], None]] = None,
        event_handler_target: Optional[Any] = None,
    ) -> None:
        self._behavioral_enabled = bool(behavioral_monitoring)
        self.behavioral_monitor = behavioral_monitor
        self.usb_monitor = usb_monitor
        self._native_probe = native_probe
        self._default_native_audit_provider = default_native_audit_provider
        self._native_audit_cache: Optional[dict[str, Any]] = None
        self._native_audit_checked_at: float = 0.0

        self._scan_file_cb = scan_file
        self._should_scan_file_cb = should_scan_file
        self._internal_artifact_cb = internal_artifact_checker
        self._remediation_ready_cb = remediation_ready_checker
        self._engine_subsystems_cb = engine_subsystems_provider
        self._extra_watched_folders_cb = extra_watched_folders_provider

        self._on_threat_cb = on_threat
        self._on_status_changed_cb = on_status_changed
        self._on_error_cb = on_error
        self._on_health_changed_cb = on_health_changed

        self._recovery_store = PersistentRecoveryStore(recovery_db_path)

        self._enabled = False
        self._health = ProtectionHealth.STOPPED
        self._health_reasons: list[str] = []
        self._observer: Optional[Observer] = Observer()
        self._event_handler = RealTimeEventHandler(event_handler_target or self)
        self._watched_paths: set[Path] = set()
        self._watches: dict[Path, Any] = {}
        self._lock = threading.RLock()
        self._reconcile_lock = threading.Lock()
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
        self._startup_reconcile_status: str = StartupReconcileStatus.NOT_RUN.value
        self._startup_reconcile_error: Optional[str] = None
        self._configured_roots: list[str] = []
        self._failed_roots: dict[str, str] = {}
        self._skipped_roots: dict[str, str] = {}
        self._tamper_issues: list[str] = []
        self._monitoring_errors = 0
        self._last_error: Optional[str] = None
        self._last_update_error: Optional[str] = None
        self._remediation_error: Optional[str] = None
        self._restarts_attempted = 0

    @property
    def recovery_generation(self) -> int:
        return self._recovery_store.get_generation()

    def invalidate_recovery_generation(self, *, reset_active_jobs: bool = True) -> int:
        """Advance recovery generation to invalidate stale cursors or post-update scans."""
        new_gen = self._recovery_store.increment_generation(reset_active_jobs=reset_active_jobs)
        with self._lock:
            self._scanned_files.clear()
        self._update_health()
        return new_gen

    def set_tamper_issues(self, issues: list[str]) -> None:
        """Expose verified integrity/tamper findings inside real-time protection health."""
        with self._lock:
            self._tamper_issues = list(issues)
        self._update_health()

    def record_update_result(self, success: bool, error: Optional[str] = None) -> None:
        """Track definition update success/failure as part of protection health (WDI-008)."""
        with self._lock:
            self._last_update_error = None if success else str(error or "definition_update_failed")
        self._update_health()

    def set_remediation_error(self, error: Optional[str]) -> None:
        """Expose remediation/quarantine subsystem failures inside real-time protection health."""
        with self._lock:
            self._remediation_error = str(error) if error else None
        self._update_health()

    def refresh_native_status(self) -> dict[str, Any]:
        """Independently probe native Windows service, named-pipe IPC, and minifilter state."""
        if self._native_probe is not None:
            audit = dict(self._native_probe())
        elif self._default_native_audit_provider is not None:
            audit = dict(self._default_native_audit_provider())
        else:
            audit = {
                "service_healthy": False,
                "driver_healthy": False,
                "ipc_connected": False,
            }
        service_healthy = bool(audit.get("service_healthy", False))
        driver_healthy = bool(audit.get("driver_healthy", False))
        audit["system_wide_coverage"] = bool(service_healthy and driver_healthy)
        audit["kernel_mode_verified"] = bool(audit["system_wide_coverage"])
        self._native_audit_cache = audit
        self._native_audit_checked_at = time.monotonic()
        return dict(audit)

    def _get_native_audit(self) -> dict[str, Any]:
        if self._native_probe is not None:
            return self.refresh_native_status()
        now = time.monotonic()
        if self._native_audit_cache is None or (now - self._native_audit_checked_at) >= 5.0:
            return self.refresh_native_status()
        return dict(self._native_audit_cache)

    def _check_remediation_ready(self) -> tuple[bool, Optional[str]]:
        if self._remediation_error:
            return False, self._remediation_error
        if self._remediation_ready_cb is not None:
            return self._remediation_ready_cb()
        return True, None

    def _evaluate_engine_subsystems(self) -> dict[str, Any]:
        if self._engine_subsystems_cb is not None:
            return self._engine_subsystems_cb()
        return {
            "definition_version": "0.0.0",
            "definition_freshness": "empty",
            "definitions_current": False,
            "detectors_ready": 0,
            "detectors_total": 0,
            "degraded_detectors": [],
            "failed_detectors": ["engine_unavailable"],
            "stuck_detector_workers": 0,
            "self_defense_healthy": False,
            "engine_state": "failed",
        }

    def _compute_coverage_ratio(self) -> float:
        watched = len(self._watched_paths)
        failed = len(self._failed_roots)
        eligible = watched + failed
        if eligible == 0:
            return 1.0 if (self._enabled and failed == 0) else 0.0
        return round(watched / eligible, 4)

    def _compute_health(self) -> tuple[ProtectionHealth, list[str]]:
        if not self._enabled:
            if self._health == ProtectionHealth.ERROR and self._last_error:
                return ProtectionHealth.ERROR, ["startup_failure"]
            return ProtectionHealth.STOPPED, []

        reasons: list[str] = []
        fatal_reasons: list[str] = []
        observer_alive = bool(self._observer and self._observer.is_alive())
        worker_alive = bool(self._worker_thread and self._worker_thread.is_alive())
        try:
            job_counts = self._recovery_store.counts()
        except sqlite3.Error:
            job_counts = {"pending": len(self._dirty_dirs), "completed": 0, "failed": 0}
            reasons.append("recovery_store_unreadable")

        if not observer_alive:
            reasons.append("observer_not_alive")
        if not worker_alive:
            reasons.append("worker_not_alive")
        if not observer_alive and not worker_alive:
            fatal_reasons.append("observer_and_worker_stopped")

        qsize = self._event_queue.qsize()
        if qsize >= max(1, int(self._queue_maxsize)):
            reasons.append("event_queue_saturated")
        if self._unrecovered_drops > 0 or job_counts["pending"] > 0:
            reasons.append("event_queue_overflow")
        if job_counts["pending"] > 0:
            reasons.append("pending_recovery_jobs")
        if job_counts["failed"] > 0:
            reasons.append("failed_recovery_jobs")
        if self._dirty_dirs:
            reasons.append("pending_dirty_dir_recovery")
        if self._failed_roots:
            reasons.append("failed_watch_roots")
        if self._startup_reconcile_status in (
            StartupReconcileStatus.PENDING.value,
            StartupReconcileStatus.IN_PROGRESS.value,
            StartupReconcileStatus.PARTIAL.value,
            StartupReconcileStatus.FAILED.value,
        ):
            reasons.append(f"startup_reconciliation_{self._startup_reconcile_status}")
        if self._monitoring_errors > 0:
            reasons.append("monitoring_errors")
        if self._tamper_issues:
            reasons.append("integrity_tamper_detected")

        sub = self._evaluate_engine_subsystems()
        freshness = sub["definition_freshness"]
        if freshness == "empty":
            reasons.append("definitions_empty")
            fatal_reasons.append("definitions_empty")
        elif freshness != "fresh":
            reasons.append(f"definitions_{freshness}")

        if sub["detectors_ready"] == 0 or sub["engine_state"] == "failed":
            reasons.append("scanner_no_ready_detectors")
            fatal_reasons.append("scanner_no_ready_detectors")
        if sub["failed_detectors"]:
            reasons.append("scanner_failed_detectors")
        if sub["degraded_detectors"]:
            reasons.append("scanner_degraded_detectors")
        if sub["stuck_detector_workers"] > 0:
            reasons.append("scanner_stuck_detector_workers")
        if not sub["self_defense_healthy"]:
            reasons.append("self_defense_unhealthy")

        if self._last_update_error:
            reasons.append("definition_update_failed")

        rem_ready, _rem_err = self._check_remediation_ready()
        if not rem_ready:
            reasons.append("remediation_unavailable")

        unique_reasons = list(dict.fromkeys(reasons))

        if fatal_reasons:
            return ProtectionHealth.ERROR, unique_reasons
        if unique_reasons:
            return ProtectionHealth.DEGRADED, unique_reasons
        return ProtectionHealth.ACTIVE, []

    def _update_health(self, *, emit: bool = True) -> ProtectionHealth:
        new_state, reasons = self._compute_health()
        changed = new_state != self._health or reasons != self._health_reasons
        self._health = new_state
        self._health_reasons = reasons
        if changed and emit and self._on_health_changed_cb is not None:
            self._on_health_changed_cb(new_state.value)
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
            else:
                self._event_queue.task_done()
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
                            self._watch_directory(p, required=True)
                        else:
                            self._failed_roots[str(p)] = "directory_missing"
                except Exception as exc:
                    self._record_error(f"Observer recovery failed: {exc}")

            self._update_health()

    def _default_watch_directories(self) -> tuple[list[Path], list[Path]]:
        """Return `(optional_os_candidates, explicit_user_roots)` deduplicated."""
        user_profile = Path.home()
        optional_candidates = [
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
                optional_candidates.append(Path(public_root) / "Desktop")
            program_data = os.environ.get("ProgramData")
            if program_data:
                optional_candidates.append(
                    Path(program_data)
                    / "Microsoft"
                    / "Windows"
                    / "Start Menu"
                    / "Programs"
                    / "Startup"
                )
            tmp_dir = Path(tempfile.gettempdir())
            if tmp_dir != Path("/"):
                optional_candidates.append(tmp_dir)
        else:
            tmp_dir = Path(tempfile.gettempdir())
            if tmp_dir.name != "tmp":
                optional_candidates.append(tmp_dir)

        explicit_roots: list[Path] = []
        if self._extra_watched_folders_cb is not None:
            for raw_dir in self._extra_watched_folders_cb():
                if raw_dir:
                    explicit_roots.append(Path(raw_dir))

        seen: set[Path] = set()
        deduped_opt: list[Path] = []
        for candidate in optional_candidates:
            try:
                norm = normalize_path(candidate)
            except OSError:
                deduped_opt.append(candidate)
                continue
            if norm not in seen:
                seen.add(norm)
                deduped_opt.append(candidate)

        deduped_explicit: list[Path] = []
        for candidate in explicit_roots:
            try:
                norm = normalize_path(candidate)
            except OSError:
                deduped_explicit.append(candidate)
                continue
            if norm not in seen:
                seen.add(norm)
                deduped_explicit.append(candidate)

        return deduped_opt, deduped_explicit

    def enable(self) -> bool:
        """Enable real-time protection, watchdog monitoring, and background event worker."""
        if self._enabled:
            return True

        try:
            self._failed_roots.clear()
            self._skipped_roots.clear()
            self._configured_roots = []

            if self._observer is None or not self._observer.is_alive():
                self._observer = Observer()
            self._event_queue = queue.Queue(maxsize=self._queue_maxsize)
            self._start_worker()
            self._observer.start()

            optional_dirs, explicit_dirs = self._default_watch_directories()
            for watch_dir in optional_dirs:
                if not watch_dir.exists():
                    self._skipped_roots[str(watch_dir)] = "not_present"
                    continue
                self._configured_roots.append(str(watch_dir))
                self._watch_directory(watch_dir, required=True)

            for watch_dir in explicit_dirs:
                self._configured_roots.append(str(watch_dir))
                self._watch_directory(watch_dir, required=True)

            for pending_job in self._recovery_store.list_active_jobs():
                self._dirty_dirs.add(Path(pending_job["directory"]))
            if self._recovery_store.counts()["pending"] > 0:
                self._unrecovered_drops = max(
                    self._unrecovered_drops, self._recovery_store.counts()["pending"]
                )

            if self._startup_reconcile_enabled and self._watched_paths:
                self._startup_reconcile_status = StartupReconcileStatus.PENDING.value
            elif self._startup_reconcile_enabled:
                self._startup_reconcile_status = StartupReconcileStatus.COMPLETED.value
            else:
                self._startup_reconcile_status = StartupReconcileStatus.NOT_RUN.value
            self._startup_reconcile_error = None

            self._enabled = True
            self._start_watchdog()
            if self._behavioral_enabled and self.behavioral_monitor is not None:
                self.behavioral_monitor.start()
            if self.usb_monitor is not None:
                self.usb_monitor.start()
            self._update_health()

            if self._startup_reconcile_enabled and self._watched_paths:
                self._startup_thread = threading.Thread(
                    target=self._run_startup_reconcile_async,
                    name="sentinel-realtime-startup-reconcile",
                    daemon=True,
                )
                self._startup_thread.start()

            if self._on_status_changed_cb is not None:
                self._on_status_changed_cb(True)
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
            if self._on_health_changed_cb is not None:
                self._on_health_changed_cb(ProtectionHealth.ERROR.value)
            return False

    def _run_startup_reconcile_async(self) -> None:
        try:
            self.reconcile_startup(max_files=250, recent_seconds=3600.0)
        except Exception as exc:
            self._startup_reconcile_status = StartupReconcileStatus.FAILED.value
            self._startup_reconcile_error = str(exc)
            logger.debug("Startup reconciliation ended early: %s", exc)
            self._update_health()

    def disable(self) -> bool:
        """Disable real-time protection and shut down worker, watchdog, and observer cleanly."""
        if not self._enabled:
            return True

        try:
            if self.usb_monitor is not None:
                self.usb_monitor.stop()
            if self._behavioral_enabled and self.behavioral_monitor is not None:
                self.behavioral_monitor.stop()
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
            if self._on_status_changed_cb is not None:
                self._on_status_changed_cb(False)
            return True
        except Exception as exc:
            self._record_error(f"Failed stopping real-time protection: {exc}")
            self._enabled = False
            self._update_health()
            return False

    def is_enabled(self) -> bool:
        return self._enabled

    def _watch_directory(self, path: Path, *, required: bool = False) -> bool:
        key = str(path)
        try:
            if path.is_symlink():
                self._failed_roots[key] = "symlink_rejected"
                self._update_health()
                return False
            if not path.exists():
                if required:
                    self._failed_roots[key] = "path_missing"
                    self._update_health()
                return False
            if not path.is_dir():
                self._failed_roots[key] = "not_a_directory"
                self._update_health()
                return False
            if path not in self._watched_paths and self._observer is not None:
                watch = self._observer.schedule(self._event_handler, key, recursive=True)
                self._watched_paths.add(path)
                self._watches[path] = watch
                self._failed_roots.pop(key, None)
                self._skipped_roots.pop(key, None)
                return True
            return path in self._watched_paths
        except Exception as exc:
            self._failed_roots[key] = f"watch_error: {exc}"
            self._record_error(f"Failed watching directory {path}: {exc}")
        return False

    def _unwatch_directory(self, path: Path) -> bool:
        try:
            if path in self._watched_paths:
                watch = self._watches.pop(path, None)
                if watch is not None and self._observer is not None:
                    self._observer.unschedule(watch)
                self._watched_paths.discard(path)
                self._failed_roots.pop(str(path), None)
                self._update_health()
                return True
        except Exception as exc:
            self._record_error(f"Failed unwatching directory {path}: {exc}")
        return False

    def add_watch_path(self, path: Path) -> bool:
        if not self._enabled:
            return False
        if str(path) not in self._configured_roots:
            self._configured_roots.append(str(path))
        ok = self._watch_directory(path, required=True)
        self._update_health()
        return ok

    def remove_watch_path(self, path: Path) -> bool:
        return self._unwatch_directory(path)

    def get_watched_paths(self) -> list[Path]:
        return list(self._watched_paths)

    def _record_error(self, message: str) -> None:
        self._monitoring_errors += 1
        self._last_error = message
        logger.warning(message)
        self._update_health()
        if self._on_error_cb is not None:
            self._on_error_cb(message)

    def _is_internal_sentinel_artifact(self, file_path: Path) -> bool:
        if self._internal_artifact_cb is not None:
            return bool(self._internal_artifact_cb(file_path))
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
        """Fast lock-protected debounce & enqueue with persistent overflow recovery fallback."""
        if self._is_internal_sentinel_artifact(file_path):
            return

        if self._behavioral_enabled and self.behavioral_monitor is not None:
            op = "renamed" if event_type == "moved" else event_type
            try:
                self.behavioral_monitor.record_file_activity(
                    FileActivityEvent(path=str(file_path), operation=op)
                )
            except Exception:
                pass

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
            try:
                self._recovery_store.enqueue_directory(parent_dir, reason=f"{event_type}_queue_full")
            except Exception as exc:
                self._record_error(f"Failed persisting dirty directory recovery job: {exc}")
            self._update_health()
            logger.warning("Real-time event queue full; persisted parent recovery for %s", file_path)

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

    def _should_scan_file(self, file_path: Path) -> bool:
        if self._should_scan_file_cb is not None:
            return bool(self._should_scan_file_cb(file_path))
        return self._stat_regular_identity(file_path) is not None

    def _scan_file(self, file_path: Path) -> Any:
        if self._scan_file_cb is not None:
            return self._scan_file_cb(file_path)
        return None

    def _scan_with_identity_validation(self, target: Path) -> Any:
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
                try:
                    self._recovery_store.enqueue_directory(target.parent, reason="mid_scan_mutation")
                except Exception:
                    pass

        if threat is not None and self._on_threat_cb is not None:
            self._on_threat_cb(threat)
        return threat

    def reconcile_dirty_directories(
        self, max_files_per_dir: int = 128, *, _abort_on_stop: bool = False
    ) -> int:
        batch_limit = max(1, int(max_files_per_dir))

        with self._reconcile_lock:
            if _abort_on_stop and self._worker_stop.is_set():
                return 0

            with self._lock:
                pending_mem = list(self._dirty_dirs)
            for mem_dir in pending_mem:
                self._recovery_store.enqueue_directory(mem_dir, reason="in_memory_dirty")

            jobs = self._recovery_store.list_active_jobs()
            recovered = 0

            for job in jobs:
                if _abort_on_stop and self._worker_stop.is_set():
                    break

                dir_str = job["directory"]
                job_gen = int(job["generation"])
                cursor_name = str(job["cursor_name"] or "")
                d = Path(dir_str)

                if not d.exists() or d.is_symlink() or not d.is_dir():
                    self._recovery_store.advance_job(
                        dir_str,
                        expected_generation=job_gen,
                        cursor_name=cursor_name,
                        files_delta=0,
                        completed=True,
                    )
                    with self._lock:
                        self._dirty_dirs.discard(d)
                    continue

                try:
                    candidates: list[tuple[str, Path]] = []
                    with os.scandir(d) as it:
                        for entry in it:
                            if entry.name <= cursor_name:
                                continue
                            if entry.is_symlink():
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            p = Path(entry.path)
                            if self._is_internal_sentinel_artifact(p):
                                continue
                            candidates.append((entry.name, p))
                    candidates.sort(key=lambda pair: pair[0])
                except OSError as exc:
                    self._recovery_store.advance_job(
                        dir_str,
                        expected_generation=job_gen,
                        cursor_name=cursor_name,
                        files_delta=0,
                        completed=False,
                        error=str(exc),
                    )
                    self._record_error(f"Dirty directory reconciliation failed for {d}: {exc}")
                    continue

                has_more = len(candidates) > batch_limit
                batch = candidates[:batch_limit]
                new_cursor = cursor_name
                batch_count = 0
                aborted = False

                for name, p in batch:
                    if self.recovery_generation != job_gen:
                        break
                    if _abort_on_stop and self._worker_stop.is_set():
                        aborted = True
                        break
                    new_cursor = name
                    batch_count += 1
                    recovered += 1
                    self._scan_with_identity_validation(p)

                if self.recovery_generation != job_gen:
                    continue

                completed = (not has_more) and (not aborted)
                committed = self._recovery_store.advance_job(
                    dir_str,
                    expected_generation=job_gen,
                    cursor_name=new_cursor,
                    files_delta=batch_count,
                    completed=completed,
                )
                if committed and completed:
                    with self._lock:
                        self._dirty_dirs.discard(d)
                if aborted:
                    break

            self._dropped_recoveries += recovered
            counts = self._recovery_store.counts()
            with self._lock:
                if counts["pending"] == 0 and counts["failed"] == 0 and not self._dirty_dirs:
                    self._unrecovered_drops = 0
                else:
                    self._unrecovered_drops = max(counts["pending"], len(self._dirty_dirs))
            self._update_health()
            return recovered

    def reconcile_startup(
        self,
        *,
        max_files: int = 500,
        recent_seconds: float = 3600.0,
        dirs: Optional[list[Path]] = None,
    ) -> int:
        targets = list(dirs) if dirs is not None else list(self._watched_paths)
        now_wall = time.time()
        scanned_count = 0
        hit_limit = False
        had_dir_errors = False

        self._startup_reconcile_status = StartupReconcileStatus.IN_PROGRESS.value
        self._startup_reconcile_error = None
        self._update_health()

        try:
            for root_dir in targets:
                if self._worker_stop.is_set():
                    hit_limit = True
                    break
                if scanned_count >= max_files:
                    hit_limit = True
                    break
                if not root_dir.exists() or root_dir.is_symlink() or not root_dir.is_dir():
                    continue
                stack: list[tuple[Path, int]] = [(root_dir, 0)]
                while stack and not self._worker_stop.is_set():
                    if scanned_count >= max_files:
                        hit_limit = True
                        break
                    cur_dir, depth = stack.pop()
                    subdirs: list[Path] = []
                    try:
                        with os.scandir(cur_dir) as it:
                            for entry in sorted(it, key=lambda e: e.name):
                                if self._worker_stop.is_set():
                                    hit_limit = True
                                    break
                                if scanned_count >= max_files:
                                    hit_limit = True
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
                        had_dir_errors = True
                        self._startup_reconcile_error = f"{cur_dir}: {exc}"
                        logger.debug("Startup reconciliation skipped %s: %s", cur_dir, exc)
                        continue
                    for sd in subdirs:
                        stack.append((sd, depth + 1))

            self._startup_reconciled_files += scanned_count
            if hit_limit or had_dir_errors:
                self._startup_reconcile_status = StartupReconcileStatus.PARTIAL.value
            else:
                self._startup_reconcile_status = StartupReconcileStatus.COMPLETED.value
        except Exception as exc:
            self._startup_reconcile_status = StartupReconcileStatus.FAILED.value
            self._startup_reconcile_error = str(exc)
            self._record_error(f"Startup reconciliation failed: {exc}")
        finally:
            self._update_health()

        return scanned_count

    def _worker_loop(self) -> None:
        while not self._worker_stop.is_set():
            try:
                target = self._event_queue.get(timeout=0.1)
            except queue.Empty:
                if self._worker_stop.is_set():
                    break
                try:
                    if self._dirty_dirs or self._recovery_store.counts()["pending"] > 0:
                        self.reconcile_dirty_directories(_abort_on_stop=True)
                except sqlite3.Error as exc:
                    if self._worker_stop.is_set():
                        break
                    self._record_error(f"Recovery worker DB error: {exc}")
                continue
            try:
                if target is None or self._worker_stop.is_set():
                    break

                try:
                    if not self._wait_for_stability(target):
                        continue
                    self._scan_with_identity_validation(target)
                except Exception as exc:
                    self._record_error(f"Worker error processing {target}: {exc}")
            finally:
                self._event_queue.task_done()

    def scan_file_now(self, file_path: Path) -> Any:
        if self._stat_regular_identity(file_path) is None:
            return None
        return self._scan_file(file_path)

    def get_health(self) -> dict[str, Any]:
        state, reasons = self._compute_health()
        job_counts = self._recovery_store.counts()
        sub = self._evaluate_engine_subsystems()
        rem_ready, rem_err = self._check_remediation_ready()
        native = self._get_native_audit()
        qsize = self._event_queue.qsize()
        sat_ratio = round(min(1.0, qsize / max(1, self._queue_maxsize)), 4)
        sys_wide = bool(native.get("system_wide_coverage", False))
        if not self._enabled:
            scope = "on_demand_only"
        elif sys_wide:
            scope = "kernel_and_user_mode"
        else:
            scope = "user_mode_watched_folders"

        behavioral_alerts = 0
        behavioral_active = False
        if self.behavioral_monitor is not None:
            try:
                b_sum = self.behavioral_monitor.summary()
                behavioral_alerts = b_sum.total_alerts
                behavioral_active = b_sum.monitoring_active
            except Exception:
                pass
        usb_status: dict[str, Any] = {}
        if self.usb_monitor is not None:
            try:
                usb_status = self.usb_monitor.status()
            except Exception:
                pass

        return {
            "state": state.value,
            "enabled": self._enabled,
            "observer_alive": bool(self._observer and self._observer.is_alive()),
            "worker_alive": bool(self._worker_thread and self._worker_thread.is_alive()),
            "watched_paths": len(self._watched_paths),
            "configured_roots": list(self._configured_roots),
            "failed_roots": dict(self._failed_roots),
            "skipped_roots": dict(self._skipped_roots),
            "coverage_ratio": self._compute_coverage_ratio(),
            "coverage_scope": scope,
            "system_wide_coverage": sys_wide,
            "native_service_healthy": bool(native.get("service_healthy", False)),
            "native_driver_healthy": bool(native.get("driver_healthy", False)),
            "ipc_connected": bool(native.get("ipc_connected", False)),
            "kernel_mode_verified": sys_wide,
            "definition_version": sub["definition_version"],
            "definition_freshness": sub["definition_freshness"],
            "definitions_current": sub["definitions_current"],
            "detectors_ready": sub["detectors_ready"],
            "detectors_total": sub["detectors_total"],
            "degraded_detectors": sub["degraded_detectors"],
            "failed_detectors": sub["failed_detectors"],
            "stuck_detector_workers": sub["stuck_detector_workers"],
            "self_defense_healthy": sub["self_defense_healthy"],
            "update_healthy": self._last_update_error is None,
            "last_update_error": self._last_update_error,
            "remediation_ready": rem_ready,
            "remediation_error": rem_err,
            "queue_size": qsize,
            "queue_maxsize": self._queue_maxsize,
            "queue_saturation_ratio": sat_ratio,
            "queue_saturated": qsize >= self._queue_maxsize,
            "dirty_dirs_pending": len(self._dirty_dirs),
            "pending_recovery_jobs": job_counts["pending"],
            "completed_recovery_jobs": job_counts["completed"],
            "failed_recovery_jobs": job_counts["failed"],
            "recovery_generation": self.recovery_generation,
            "startup_reconcile_status": self._startup_reconcile_status,
            "startup_reconcile_error": self._startup_reconcile_error,
            "startup_reconciled_files": self._startup_reconciled_files,
            "dropped_events": self._dropped_events,
            "unrecovered_drops": self._unrecovered_drops,
            "dropped_recoveries": self._dropped_recoveries,
            "monitoring_errors": self._monitoring_errors,
            "restarts_attempted": self._restarts_attempted,
            "tamper_issues": list(self._tamper_issues),
            "behavioral_alerts": behavioral_alerts,
            "behavioral_active": behavioral_active,
            "usb_monitor": usb_status,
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
            "failed_roots": health["failed_roots"],
            "coverage_ratio": health["coverage_ratio"],
            "recently_scanned": len(self._scanned_files),
            "queue_size": self._event_queue.qsize(),
            "queue_maxsize": self._queue_maxsize,
            "dropped_events": self._dropped_events,
            "dirty_dirs_pending": health["dirty_dirs_pending"],
            "pending_recovery_jobs": health["pending_recovery_jobs"],
            "recovery_generation": health["recovery_generation"],
            "dropped_recoveries": self._dropped_recoveries,
            "startup_reconcile_status": health["startup_reconcile_status"],
            "startup_reconciled_files": health["startup_reconciled_files"],
            "monitoring_errors": health["monitoring_errors"],
            "last_error": self._last_error,
        }
