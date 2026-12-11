"""Real-time filesystem event adapter backed by persistent recovery & SentinelEngine."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from enum import Enum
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
from sentinel.engine.behavioral import (
    BehavioralAlert,
    BehavioralMonitorEngine,
    BehaviorSeverity,
    FileActivityEvent,
)
from sentinel.engine.models import FileOutcome, Verdict
from sentinel.engine.scanning.traversal import is_path_excluded, normalize_path
from sentinel.engine.scanning.usb_monitor import USBScanEvent
from sentinel.engine.verdict import VerdictPolicy
from sentinel.utils.paths import app_data_dir, quarantine_dir

logger = logging.getLogger("sentinel.core.realtime")


class ProtectionHealth(str, Enum):
    """Explicit operational state of RealTimeProtection."""

    STOPPED = "stopped"
    ACTIVE = "active"
    DEGRADED = "degraded"
    ERROR = "error"


class StartupReconcileStatus(str, Enum):
    """Truthful status of startup filesystem reconciliation."""

    NOT_RUN = "not_run"
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class PersistentRecoveryStore:
    """
    Durable SQLite store for lost-event directory recovery jobs, deterministic
    batch continuation cursors, and generation invalidation fencing.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _raw_connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _connect(self) -> sqlite3.Connection:
        conn = self._raw_connect()
        try:
            ready = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'recovery_state'"
                ).fetchone()
                is not None
            )
        except sqlite3.Error:
            ready = False
        if ready:
            return conn
        conn.close()
        self._init_schema()
        return self._raw_connect()

    def _init_schema(self) -> None:
        with self._lock, closing(self._raw_connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    generation INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_jobs (
                    directory TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    cursor_name TEXT NOT NULL DEFAULT '',
                    files_processed INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL DEFAULT '',
                    last_error TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            )
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT OR IGNORE INTO recovery_state (id, generation, updated_at)
                VALUES (1, 1, ?)
                """,
                (now,),
            )
            conn.commit()

    def get_generation(self) -> int:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()
            return int(row["generation"]) if row else 1

    def increment_generation(self, *, reset_active_jobs: bool = True) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                "UPDATE recovery_state SET generation = generation + 1, updated_at = ? WHERE id = 1",
                (now,),
            )
            new_gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            if reset_active_jobs:
                conn.execute(
                    """
                    UPDATE recovery_jobs
                    SET generation = ?, status = 'pending', cursor_name = '',
                        files_processed = 0, last_error = NULL, updated_at = ?
                    WHERE status IN ('pending', 'in_progress')
                    """,
                    (new_gen, now),
                )
            conn.commit()
            return new_gen

    def enqueue_directory(self, directory: Path | str, *, reason: str = "queue_overflow") -> int:
        dir_str = str(directory)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            existing = conn.execute(
                "SELECT generation, status, cursor_name FROM recovery_jobs WHERE directory = ?",
                (dir_str,),
            ).fetchone()
            if existing is None or existing["status"] in ("completed", "failed") or int(existing["generation"]) != gen:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO recovery_jobs (
                        directory, generation, status, cursor_name, files_processed,
                        reason, last_error, updated_at
                    ) VALUES (?, ?, 'pending', '', 0, ?, NULL, ?)
                    """,
                    (dir_str, gen, reason, now),
                )
            else:
                conn.execute(
                    """
                    UPDATE recovery_jobs
                    SET status = CASE WHEN status = 'in_progress' THEN 'in_progress' ELSE 'pending' END,
                        reason = ?, updated_at = ?
                    WHERE directory = ? AND generation = ?
                    """,
                    (reason, now, dir_str, gen),
                )
            conn.commit()
            return gen

    def list_active_jobs(self) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            rows = conn.execute(
                """
                SELECT directory, generation, status, cursor_name, files_processed, reason, last_error, updated_at
                FROM recovery_jobs
                WHERE status IN ('pending', 'in_progress')
                  AND generation = ?
                ORDER BY updated_at ASC, directory ASC
                """,
                (gen,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_job(self, directory: Path | str) -> Optional[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM recovery_jobs WHERE directory = ?", (str(directory),)
            ).fetchone()
            return dict(row) if row else None

    def advance_job(
        self,
        directory: str,
        *,
        expected_generation: int,
        cursor_name: str,
        files_delta: int,
        completed: bool,
        error: Optional[str] = None,
    ) -> bool:
        """
        Update recovery cursor atomically if and only if the job's generation has
        not been invalidated while the batch was in progress.
        """
        now = datetime.now(timezone.utc).isoformat()
        if error is not None:
            new_status = "failed"
        elif completed:
            new_status = "completed"
        else:
            new_status = "in_progress"

        with self._lock, closing(self._connect()) as conn:
            cur = conn.execute(
                """
                UPDATE recovery_jobs
                SET status = ?, cursor_name = ?, files_processed = files_processed + ?,
                    last_error = ?, updated_at = ?
                WHERE directory = ? AND generation = ?
                """,
                (
                    new_status,
                    cursor_name,
                    max(0, int(files_delta)),
                    error,
                    now,
                    directory,
                    int(expected_generation),
                ),
            )
            conn.commit()
            return cur.rowcount > 0

    def counts(self) -> dict[str, int]:
        with self._lock, closing(self._connect()) as conn:
            gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status IN ('pending', 'in_progress') AND generation = ? THEN 1 ELSE 0 END) AS pending,
                    SUM(CASE WHEN status = 'completed' AND generation = ? THEN 1 ELSE 0 END) AS completed,
                    SUM(CASE WHEN status = 'failed' AND generation = ? THEN 1 ELSE 0 END) AS failed
                FROM recovery_jobs
                """,
                (gen, gen, gen),
            ).fetchone()
            return {
                "pending": int(row["pending"] or 0) if row else 0,
                "completed": int(row["completed"] or 0) if row else 0,
                "failed": int(row["failed"] or 0) if row else 0,
            }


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
    Event-driven real-time file monitor using debounced, bounded worker queues,
    persistent dropped-event recovery jobs with continuation and generation fencing,
    truthful startup reconciliation & coverage reporting, and SentinelEngine scanning.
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
        recovery_db_path: Optional[Path] = None,
        behavioral_monitoring: bool = True,
        native_probe: Optional[Any] = None,
    ):
        super().__init__()
        self.settings = settings or SettingsStore()
        self.logger = logger or ActivityLogger(None)
        self.quarantine = quarantine or QuarantineManager(None)

        self.signature_db = SignatureDatabase()
        self.signature_checker = SignatureChecker(self.signature_db)
        self._engine = SentinelEngine.default()
        self._behavioral_enabled = bool(behavioral_monitoring)
        self._native_probe = native_probe
        self._native_audit_cache: Optional[dict[str, Any]] = None
        self._native_audit_checked_at: float = 0.0
        self.behavioral_monitor: BehavioralMonitorEngine = self._engine.create_behavioral_monitor()
        self.behavioral_monitor._on_alert = self._on_behavioral_alert
        self.usb_monitor = self._engine.create_usb_monitor(
            auto_scan_on_connect=True,
            poll_interval_seconds=2.5,
            on_event=self._on_usb_event,
        )

        default_rec_db = app_data_dir() / "realtime_recovery.db"
        self._recovery_store = PersistentRecoveryStore(recovery_db_path or default_rec_db)

        self._enabled = False
        self._health = ProtectionHealth.STOPPED
        self._health_reasons: list[str] = []
        self._observer: Optional[Observer] = Observer()
        self._event_handler = RealTimeEventHandler(self)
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

    def _on_usb_event(self, event: USBScanEvent) -> None:
        """Surface BadUSB alerts and threats discovered on newly inserted USB drives."""
        if event.event_type == "badusb_alert":
            threat = ThreatItem(
                path=str(event.device.mount_path),
                threat_type=ThreatType.HEURISTIC,
                reason=event.error or "Composite USB HID/mass-storage anomaly",
                severity="high",
            )
            self.threat_detected.emit(threat)
            if self.logger and self.logger.db:
                self.logger.log_threat_found(threat.path, threat.threat_type.value)
        elif event.event_type == "scan_completed" and event.scan_result is not None:
            for res in event.scan_result.files:
                if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.TEST_ARTIFACT):
                    t_type = (
                        ThreatType.TEST
                        if res.verdict == Verdict.TEST_ARTIFACT
                        else ThreatType.KNOWN
                        if res.verdict == Verdict.MALICIOUS
                        else ThreatType.SUSPICIOUS
                    )
                    threat = ThreatItem(
                        path=str(res.path),
                        threat_type=t_type,
                        reason=res.reason or "Threat detected on USB drive",
                        severity="high" if t_type == ThreatType.KNOWN else "medium",
                    )
                    self.threat_detected.emit(threat)
                    if self.logger and self.logger.db:
                        self.logger.log_threat_found(threat.path, threat.threat_type.value)

    def _on_behavioral_alert(self, alert: BehavioralAlert) -> None:
        """Surface high/critical behavioral alerts through standard protection event pipeline."""
        if alert.severity in (BehaviorSeverity.HIGH, BehaviorSeverity.CRITICAL):
            threat = ThreatItem(
                path=alert.target or alert.process_name or alert.rule_id,
                threat_type=ThreatType.HEURISTIC,
                reason=f"[{alert.rule_id}] {alert.description}",
                severity="high" if alert.severity == BehaviorSeverity.CRITICAL else "medium",
            )
            self.threat_detected.emit(threat)
            if self.logger and self.logger.db:
                self.logger.log_threat_found(threat.path, threat.threat_type.value)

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
            self._last_update_error = None if success else (str(error or "definition_update_failed"))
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
        else:
            from sentinel.engine.integrations.protection_health import query_native_component_audit

            audit = query_native_component_audit(engine=self._engine)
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
        q = self.quarantine
        if q is None:
            return False, "quarantine_manager_missing"
        vault_path = getattr(q, "_quarantine_path", None)
        if vault_path is None:
            return False, "quarantine_vault_unconfigured"
        try:
            vp = Path(vault_path)
            if not vp.exists() or not vp.is_dir():
                return False, f"quarantine_vault_missing: {vp}"
            if getattr(q, "_service", None) is None:
                return False, "quarantine_service_unavailable"
            if getattr(q, "db", None) is not None:
                q.get_count()
        except Exception as exc:
            return False, str(exc)
        return True, None

    def _evaluate_engine_subsystems(self) -> dict[str, Any]:
        try:
            def_health = self._engine.get_definition_health()
        except Exception as exc:
            def_health = {"freshness": "empty", "version": "0.0.0", "error": str(exc)}
        try:
            eng_health = self._engine.get_protection_health()
        except Exception as exc:
            eng_health = None
            logger.debug("Engine health probe failed: %s", exc)

        freshness = str(def_health.get("freshness", "empty"))
        def_version = str(def_health.get("version", "0.0.0"))
        if eng_health is not None:
            det_ready = int(eng_health.detectors_ready)
            det_total = int(eng_health.detectors_total)
            degraded_det = list(eng_health.degraded_detectors)
            failed_det = list(eng_health.failed_detectors)
            stuck_workers = int(eng_health.stuck_detector_workers)
            self_defense_ok = bool(eng_health.self_defense_healthy)
            eng_state = eng_health.state.value
        else:
            det_ready = 0
            det_total = 0
            degraded_det = []
            failed_det = ["engine_unavailable"]
            stuck_workers = 0
            self_defense_ok = False
            eng_state = "failed"

        return {
            "definition_version": def_version,
            "definition_freshness": freshness,
            "definitions_current": freshness == "fresh",
            "detectors_ready": det_ready,
            "detectors_total": det_total,
            "degraded_detectors": degraded_det,
            "failed_detectors": failed_det,
            "stuck_detector_workers": stuck_workers,
            "self_defense_healthy": self_defense_ok,
            "engine_state": eng_state,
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

        # WDI-008 required subsystem audits: definitions, scanner readiness, updates, remediation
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

        # Preserve order without duplicates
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
            else:
                # Keep Queue.join()/unfinished-task accounting correct when
                # shutdown must make room for the sentinel.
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
        extra_watched = getattr(self.settings, "watched_folders", None)
        if callable(extra_watched):
            extra_watched = extra_watched()
        if isinstance(extra_watched, (list, tuple, set)):
            for raw_dir in extra_watched:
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

            # Hydrate dirty dir memory set from durable store if restarting mid-recovery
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
            if self._behavioral_enabled:
                self.behavioral_monitor.start()
            self.usb_monitor.start()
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
            self._startup_reconcile_status = StartupReconcileStatus.FAILED.value
            self._startup_reconcile_error = str(exc)
            logger.debug("Startup reconciliation ended early: %s", exc)
            self._update_health()

    def disable(self) -> bool:
        """Disable real-time protection and shut down worker, watchdog, and observer cleanly."""
        if not self._enabled:
            return True

        try:
            self.usb_monitor.stop()
            if self._behavioral_enabled:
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
            self.protection_status_changed.emit(False)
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
        self.monitoring_error.emit(message)

    def _is_internal_sentinel_artifact(self, file_path: Path) -> bool:
        """Never scan Sentinel's own database, cache, logs, or quarantine artifacts."""
        try:
            q_dir = normalize_path(quarantine_dir())
            data_dir = normalize_path(app_data_dir())
            recovery_db = self._recovery_store.db_path
            # SQLite may create transient sidecars beside the configured database.
            # They are implementation details, not user files: watching/scanning them
            # can recursively enqueue recovery work (especially when the DB is inside
            # a watched temp/test directory on Windows).
            recovery_db_artifacts = [
                recovery_db,
                Path(f"{recovery_db}-journal"),
                Path(f"{recovery_db}-wal"),
                Path(f"{recovery_db}-shm"),
            ]
            internal_targets = [
                q_dir,
                data_dir / "sentinel.db",
                data_dir / "signatures.db",
                data_dir / "core_definitions.db",
                data_dir / "core_definitions.restore",
                data_dir / "scan_cache.db",
                data_dir / "realtime_recovery.db",
                *recovery_db_artifacts,
                data_dir / "definitions_lkg",
                data_dir / "config.json",
            ]
            # Transient files created while applying/restoring definition
            # updates (sentinel_stage_*.db, *.restore) are internal artifacts
            # too; scanning multi-MB staged databases wastes a full engine pass.
            norm_file = normalize_path(file_path)
            if (
                norm_file.parent == data_dir
                and norm_file.name.startswith("sentinel_stage_")
                and norm_file.suffix == ".db"
            ):
                return True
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
        """Fast lock-protected debounce & enqueue with persistent overflow recovery fallback."""
        if self._is_internal_sentinel_artifact(file_path):
            return

        if self._behavioral_enabled:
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
                try:
                    self._recovery_store.enqueue_directory(target.parent, reason="mid_scan_mutation")
                except Exception:
                    pass

        if threat is not None:
            self.threat_detected.emit(threat)
        return threat

    def reconcile_dirty_directories(
        self, max_files_per_dir: int = 128, *, _abort_on_stop: bool = False
    ) -> int:
        """
        Sweep pending dirty directories in deterministic bounded batches with cursor
        continuation and recovery-generation validation.

        Returns the number of files inspected in this invocation. If directories
        contain more than `max_files_per_dir` remaining entries, the persistent
        recovery job advances its cursor and remains active until fully completed.
        """
        batch_limit = max(1, int(max_files_per_dir))

        with self._reconcile_lock:
            if _abort_on_stop and self._worker_stop.is_set():
                return 0

            # Synchronize any in-memory dirty dirs into the durable store first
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
        """Bounded sweep of recently modified files in watched folders after startup."""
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
                # Queue.empty() only means no waiting items; the worker may
                # still be scanning an item it already dequeued. Always mark
                # completion so callers can synchronize on unfinished_tasks.
                self._event_queue.task_done()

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
        """Scan a single file through SentinelEngine and handle verdict enforcement."""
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
        """Hot-reload core engine detectors, legacy definitions, caches, and recovery generation."""
        self._engine.reload_definitions()
        self.signature_db.sync_with_definition_store(self._engine.definition_store)
        self.signature_checker.clear_cache()
        self._last_update_error = None
        self.invalidate_recovery_generation(reset_active_jobs=True)
        return self._engine.definition_store.version

    def get_health(self) -> dict[str, Any]:
        """Return explicit real-time protection health state, coverage, and recovery telemetry."""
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
            "behavioral_alerts": self.behavioral_monitor.summary().total_alerts,
            "behavioral_active": self.behavioral_monitor.summary().monitoring_active,
            "usb_monitor": self.usb_monitor.status(),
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
            "startup_reconciled_files": self._startup_reconciled_files,
            "monitoring_errors": self._monitoring_errors,
            "last_error": self._last_error,
        }
