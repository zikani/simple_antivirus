"""Thin PyQt6-signal adapter wrapping the headless sentinel.engine.monitoring engine."""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from typing import Any, Optional

from PyQt6.QtCore import QObject, pyqtSignal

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
)
from sentinel.engine.models import FileOutcome, Verdict
from sentinel.engine.monitoring import (
    PersistentRecoveryStore,
    ProtectionHealth,
    RealTimeEventHandler,
    RealTimeMonitorEngine,
    StartupReconcileStatus,
)
from sentinel.engine.scanning.traversal import is_path_excluded, normalize_path
from sentinel.engine.scanning.usb_monitor import USBScanEvent
from sentinel.engine.verdict import VerdictPolicy
from sentinel.utils.paths import app_data_dir, quarantine_dir

logger = logging.getLogger("sentinel.core.realtime")

__all__ = [
    "PersistentRecoveryStore",
    "ProtectionHealth",
    "RealTimeEventHandler",
    "RealTimeProtection",
    "StartupReconcileStatus",
]

_FORWARDED_ATTRS = (
    "_recovery_store",
    "_enabled",
    "_health",
    "_health_reasons",
    "_observer",
    "_event_handler",
    "_watched_paths",
    "_watches",
    "_lock",
    "_reconcile_lock",
    "_scanned_files",
    "_recent_events",
    "_queue_maxsize",
    "_debounce_seconds",
    "_watchdog_interval",
    "_startup_reconcile_enabled",
    "_event_queue",
    "_worker_stop",
    "_worker_thread",
    "_watchdog_stop",
    "_watchdog_thread",
    "_startup_thread",
    "_dirty_dirs",
    "_max_dirty_dirs",
    "_dropped_events",
    "_unrecovered_drops",
    "_dropped_recoveries",
    "_startup_reconciled_files",
    "_startup_reconcile_status",
    "_startup_reconcile_error",
    "_configured_roots",
    "_failed_roots",
    "_skipped_roots",
    "_tamper_issues",
    "_monitoring_errors",
    "_last_error",
    "_last_update_error",
    "_remediation_error",
    "_restarts_attempted",
    "_native_probe",
    "_native_audit_cache",
    "_native_audit_checked_at",
    "_behavioral_enabled",
)


def _make_forwarding_property(attr_name: str) -> property:
    def _getter(self: "RealTimeProtection") -> Any:
        return getattr(self._monitor, attr_name)

    def _setter(self: "RealTimeProtection", value: Any) -> None:
        setattr(self._monitor, attr_name, value)

    return property(_getter, _setter)


class RealTimeProtection(QObject):
    """Qt signal adapter delegating monitoring lifecycle and recovery to RealTimeMonitorEngine."""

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
        self.behavioral_monitor: BehavioralMonitorEngine = self._engine.create_behavioral_monitor()
        self.behavioral_monitor._on_alert = self._on_behavioral_alert
        self.usb_monitor = self._engine.create_usb_monitor(
            auto_scan_on_connect=True,
            poll_interval_seconds=2.5,
            on_event=self._on_usb_event,
        )

        default_rec_db = app_data_dir() / "realtime_recovery.db"
        from sentinel.engine.integrations.protection_health import query_native_component_audit

        self._monitor = RealTimeMonitorEngine(
            recovery_db_path=recovery_db_path or default_rec_db,
            queue_maxsize=queue_maxsize,
            debounce_seconds=debounce_seconds,
            watchdog_interval=watchdog_interval,
            startup_reconcile=startup_reconcile,
            behavioral_monitoring=behavioral_monitoring,
            behavioral_monitor=self.behavioral_monitor,
            usb_monitor=self.usb_monitor,
            native_probe=native_probe,
            default_native_audit_provider=lambda: query_native_component_audit(engine=self._engine),
            scan_file=lambda p: self._scan_file(p),
            should_scan_file=lambda p: self._should_scan_file(p),
            internal_artifact_checker=lambda p: self._is_internal_sentinel_artifact(p),
            remediation_ready_checker=lambda: self._check_remediation_ready(),
            engine_subsystems_provider=lambda: self._evaluate_engine_subsystems(),
            extra_watched_folders_provider=lambda: self._extra_watched_folders(),
            on_threat=lambda t: self.threat_detected.emit(t),
            on_status_changed=lambda s: self.protection_status_changed.emit(s),
            on_error=lambda m: self.monitoring_error.emit(m),
            on_health_changed=lambda h: self.health_changed.emit(h),
            event_handler_target=self,
        )

    def _extra_watched_folders(self) -> list[Path]:
        extra = getattr(self.settings, "watched_folders", None)
        if callable(extra):
            extra = extra()
        if isinstance(extra, (list, tuple, set)):
            return [Path(raw_dir) for raw_dir in extra if raw_dir]
        return []

    def _on_usb_event(self, event: USBScanEvent) -> None:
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
        return self._monitor.recovery_generation

    def invalidate_recovery_generation(self, *, reset_active_jobs: bool = True) -> int:
        return self._monitor.invalidate_recovery_generation(reset_active_jobs=reset_active_jobs)

    def set_tamper_issues(self, issues: list[str]) -> None:
        self._monitor.set_tamper_issues(issues)

    def record_update_result(self, success: bool, error: Optional[str] = None) -> None:
        self._monitor.record_update_result(success, error=error)

    def set_remediation_error(self, error: Optional[str]) -> None:
        self._monitor.set_remediation_error(error)

    def refresh_native_status(self) -> dict[str, Any]:
        return self._monitor.refresh_native_status()

    def _get_native_audit(self) -> dict[str, Any]:
        return self._monitor._get_native_audit()

    def _check_remediation_ready(self) -> tuple[bool, Optional[str]]:
        if self._monitor._remediation_error:
            return False, self._monitor._remediation_error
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
        return self._monitor._compute_coverage_ratio()

    def _compute_health(self) -> tuple[ProtectionHealth, list[str]]:
        return self._monitor._compute_health()

    def _update_health(self, *, emit: bool = True) -> ProtectionHealth:
        return self._monitor._update_health(emit=emit)

    def _start_worker(self) -> None:
        self._monitor._start_worker()

    def _stop_worker(self) -> None:
        self._monitor._stop_worker()

    def _start_watchdog(self) -> None:
        self._monitor._start_watchdog()

    def _stop_watchdog(self) -> None:
        self._monitor._stop_watchdog()

    def _watchdog_loop(self) -> None:
        self._monitor._watchdog_loop()

    def _default_watch_directories(self) -> tuple[list[Path], list[Path]]:
        return self._monitor._default_watch_directories()

    def enable(self) -> bool:
        return self._monitor.enable()

    def disable(self) -> bool:
        return self._monitor.disable()

    def is_enabled(self) -> bool:
        return self._monitor.is_enabled()

    def _watch_directory(self, path: Path, *, required: bool = False) -> bool:
        return self._monitor._watch_directory(path, required=required)

    def _unwatch_directory(self, path: Path) -> bool:
        return self._monitor._unwatch_directory(path)

    def add_watch_path(self, path: Path) -> bool:
        return self._monitor.add_watch_path(path)

    def remove_watch_path(self, path: Path) -> bool:
        return self._monitor.remove_watch_path(path)

    def get_watched_paths(self) -> list[Path]:
        return self._monitor.get_watched_paths()

    def _record_error(self, message: str) -> None:
        self._monitor._record_error(message)

    def _is_internal_sentinel_artifact(self, file_path: Path) -> bool:
        try:
            q_dir = normalize_path(quarantine_dir())
            data_dir = normalize_path(app_data_dir())
            recovery_db = self._monitor._recovery_store.db_path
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
            norm_file = normalize_path(file_path)
            # SQLite WAL/SHM/journal files are transient implementation details,
            # not user content. Watching them causes self-generated event storms
            # and can fill the recovery queue during normal database activity.
            if norm_file.parent == data_dir and norm_file.name.lower().endswith(
                (".db-wal", ".db-shm", ".db-journal")
            ):
                return True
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
        return RealTimeMonitorEngine._stat_regular_identity(file_path)

    def _handle_file_event(self, file_path: Path, event_type: str) -> None:
        self._monitor._handle_file_event(file_path, event_type)

    def _wait_for_stability(self, file_path: Path, timeout: float = 0.25) -> bool:
        return self._monitor._wait_for_stability(file_path, timeout=timeout)

    def _scan_with_identity_validation(self, target: Path) -> Optional[ThreatItem]:
        return self._monitor._scan_with_identity_validation(target)

    def reconcile_dirty_directories(
        self, max_files_per_dir: int = 128, *, _abort_on_stop: bool = False
    ) -> int:
        return self._monitor.reconcile_dirty_directories(
            max_files_per_dir=max_files_per_dir,
            _abort_on_stop=_abort_on_stop,
        )

    def reconcile_startup(
        self,
        *,
        max_files: int = 500,
        recent_seconds: float = 3600.0,
        dirs: Optional[list[Path]] = None,
    ) -> int:
        return self._monitor.reconcile_startup(
            max_files=max_files,
            recent_seconds=recent_seconds,
            dirs=dirs,
        )

    def _worker_loop(self) -> None:
        self._monitor._worker_loop()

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
        self._engine.reload_definitions()
        self.signature_db.sync_with_definition_store(self._engine.definition_store)
        self.signature_checker.clear_cache()
        self._monitor._last_update_error = None
        self.invalidate_recovery_generation(reset_active_jobs=True)
        return self._engine.definition_store.version

    def get_health(self) -> dict[str, Any]:
        return self._monitor.get_health()

    def get_statistics(self) -> dict[str, Any]:
        return self._monitor.get_statistics()


for _attr in _FORWARDED_ATTRS:
    setattr(RealTimeProtection, _attr, _make_forwarding_property(_attr))
