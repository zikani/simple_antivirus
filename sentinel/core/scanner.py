"""QThread-based desktop compatibility adapter delegating scans to SentinelEngine."""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QThread, pyqtSignal

from sentinel.core.logger import ActivityLogger
from sentinel.core.models import ScanReport, ScanType, ThreatItem, ThreatType
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.settings import SettingsStore
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker
from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import (
    CancellationToken,
    FileOutcome,
    FileScanResult,
    ScanProfile,
    ScanProgress,
    ScanRequest,
    ScanSummary,
    Verdict,
)
from sentinel.engine.scanning.traversal import iter_scan_targets
from sentinel.engine.verdict import VerdictPolicy
from sentinel.utils.paths import full_scan_roots, quarantine_dir, quick_scan_roots

logger = logging.getLogger("sentinel.core.scanner")


def _map_result_to_threat_item(result: FileScanResult) -> Optional[ThreatItem]:
    if result.status == FileOutcome.TEST_ARTIFACT or result.verdict == Verdict.TEST_ARTIFACT:
        return ThreatItem(
            path=str(result.path),
            threat_type=ThreatType.TEST,
            reason=result.reason or "EICAR test artifact",
            severity="low",
            action="detected",
        )
    if result.status == FileOutcome.MALICIOUS or result.verdict == Verdict.MALICIOUS:
        return ThreatItem(
            path=str(result.path),
            threat_type=ThreatType.KNOWN,
            reason=result.reason or "Verified threat signature",
            severity="high",
            action="detected",
        )
    if result.status == FileOutcome.SUSPICIOUS or result.verdict == Verdict.SUSPICIOUS:
        return ThreatItem(
            path=str(result.path),
            threat_type=ThreatType.SUSPICIOUS,
            reason=result.reason or "Multiple suspicious indicators",
            severity="medium",
            action="detected",
        )
    return None


class ScanEngine(QThread):
    progress = pyqtSignal(int, str)
    threat_found = pyqtSignal(ThreatItem)
    finished = pyqtSignal(ScanReport)

    def __init__(
        self,
        scan_type: ScanType,
        custom_path: Optional[str] = None,
        settings: Optional[SettingsStore] = None,
        logger: Optional[ActivityLogger] = None,
        quarantine: Optional[QuarantineManager] = None,
        max_workers: int = 4,
        low_priority: Optional[bool] = None,
    ):
        super().__init__()
        self.scan_type = scan_type
        self.custom_path = custom_path
        self.settings = settings or SettingsStore()
        self._settings_data = self.settings._data.copy()
        self.logger = logger
        self.quarantine = quarantine
        self.max_workers = max(1, int(max_workers))
        self.low_priority = (
            bool(low_priority) if low_priority is not None else (scan_type == ScanType.FULL)
        )
        self.signature_db = SignatureDatabase()
        self.signature_checker = SignatureChecker(self.signature_db)

        self._stopped = False
        self._cancel_token = CancellationToken()
        self._files_checked = 0
        self._threats_found: list[ThreatItem] = []
        self._started_at: Optional[datetime] = None
        self.last_summary: Optional[ScanSummary] = None
        self._incomplete_items: list[dict[str, str]] = []

    def stop(self) -> None:
        self._stopped = True
        self._cancel_token.cancel()

    def run(self) -> None:
        self._stopped = False
        self._cancel_token = CancellationToken()
        self._files_checked = 0
        self._threats_found = []
        self._started_at = datetime.now()

        from sentinel.core.database import Database

        self.settings = SettingsStore()
        self.settings._data = self._settings_data
        db = Database()
        self.logger = ActivityLogger(db)
        self.quarantine = QuarantineManager(db)
        core_engine = SentinelEngine.default()
        try:
            roots = self._get_scan_roots()
            if self.settings.local_diagnostics and self.logger:
                self.logger.log("INFO", f"Scan roots: {[str(r) for r in roots]}")

            profile = {
                ScanType.QUICK: ScanProfile.QUICK,
                ScanType.FULL: ScanProfile.DEEP,
                ScanType.CUSTOM: ScanProfile.CUSTOM,
            }.get(self.scan_type, ScanProfile.STANDARD)

            request = ScanRequest(
                target=roots,
                profile=profile,
                max_file_size_mb=self.settings.max_file_size_mb,
                scan_large_files=self.settings.scan_large_files,
                exclusions=self.settings.excluded_folders,
                excluded_extensions=self.settings.excluded_extensions,
                yara_enabled=self.settings.yara_enabled,
                behavioral_enabled=self.settings.behavioral_enabled,
                heuristic_sensitivity=self.settings.heuristic_sensitivity,
                max_workers=self.max_workers,
                low_priority=self.low_priority,
                use_cache=self.settings.scan_cache_enabled,
                cancellation_token=self._cancel_token,
            )

            def on_progress(p: ScanProgress) -> None:
                self.progress.emit(p.percent, p.current_file)

            result = core_engine.scan(request, progress_callback=on_progress)
            self.last_summary = result.summary
            self._files_checked = result.summary.scanned
            self._incomplete_items = []

            for item in result.files:
                if not item.inspection_complete and len(self._incomplete_items) < 25:
                    reason_text = ", ".join(item.incomplete_reasons) if item.incomplete_reasons else (item.reason or item.status.value)
                    self._incomplete_items.append(
                        {
                            "path": str(item.path),
                            "status": item.status.value,
                            "reason": str(reason_text)[:200],
                        }
                    )
                if self._stopped:
                    continue
                threat = _map_result_to_threat_item(item)
                if threat is not None:
                    if (
                        self.quarantine
                        and self.settings.auto_quarantine
                        and VerdictPolicy.is_action_allowed(item, "auto_quarantine")[0]
                    ):
                        record = self.quarantine.quarantine(
                            item.path, threat.threat_type.value, threat.reason
                        )
                        if record:
                            threat.action = "quarantined"
                    if self.quarantine and self.quarantine.db and (
                        threat.action == "quarantined" or item.verdict == Verdict.MALICIOUS
                    ):
                        self.quarantine.db.increment_stat("threats_blocked", 1)
                    self._threats_found.append(threat)
                    self.threat_found.emit(threat)

            status_msg = (
                "Scan cancelled"
                if self._stopped or result.cancelled
                else (
                    "Scan complete"
                    if result.summary.inspection_complete
                    else f"Scan incomplete ({result.summary.completeness.value})"
                )
            )
            self.progress.emit(100, status_msg)
            self._finish_scan()
        finally:
            core_engine.shutdown()

    def _finish_scan(self) -> None:
        finished_at = datetime.now()
        started_at = self._started_at or finished_at
        duration = (finished_at - started_at).total_seconds()
        summary = self.last_summary

        cancelled = bool(self._stopped or (summary.scan_cancelled if summary else False))
        incomplete_files = summary.incomplete if summary else 0
        skipped_files = summary.skipped if summary else 0
        inaccessible_files = summary.inaccessible if summary else 0
        error_files = summary.error if summary else 0
        if summary is not None:
            inspection_complete = bool(summary.inspection_complete and not self._stopped)
            completeness = "cancelled" if cancelled else summary.completeness.value
        else:
            inspection_complete = not self._stopped
            completeness = "cancelled" if cancelled else "complete"

        incomplete_reasons: dict[str, int] = dict(
            getattr(summary, "incomplete_reason_counts", {}) or {}
        )
        if cancelled and not incomplete_reasons:
            incomplete_reasons["scan_cancelled"] = 1

        report = ScanReport(
            scan_type=self.scan_type,
            files_checked=self._files_checked,
            threats_found=len(self._threats_found),
            duration_seconds=duration,
            started_at=started_at,
            finished_at=finished_at,
            threats=self._threats_found,
            inspection_complete=inspection_complete,
            completeness=completeness,
            cancelled=cancelled,
            incomplete_files=incomplete_files,
            skipped_files=skipped_files,
            inaccessible_files=inaccessible_files,
            error_files=error_files,
            incomplete_reasons=incomplete_reasons,
            incomplete_items=list(self._incomplete_items),
        )
        if self.logger:
            self.logger.log(
                "INFO" if inspection_complete else "WARN",
                f"Scan finished ({completeness}): {self._files_checked} files checked, "
                f"{len(self._threats_found)} threats found, incomplete={incomplete_files}",
            )
        self.finished.emit(report)

    def _get_scan_roots(self) -> list[Path]:
        if self.scan_type == ScanType.QUICK:
            return quick_scan_roots()
        if self.scan_type == ScanType.FULL:
            return full_scan_roots()
        if self.scan_type == ScanType.CUSTOM and self.custom_path:
            return [Path(self.custom_path)]
        return []

    def _collect_files_with_priority(
        self, roots: list[Path], excluded: list[str]
    ) -> list[tuple[Path, str]]:
        """Compatibility streaming collector with priority labels (capped only for legacy callers)."""
        files: list[tuple[Path, str]] = []
        excluded_exts = list(self.settings.excluded_extensions) if self.settings else []
        for disc in iter_scan_targets(
            roots,
            exclusions=excluded,
            excluded_extensions=excluded_exts,
            system_exclusions=[quarantine_dir()],
            cancellation_token=self._cancel_token,
        ):
            if disc.direct_outcome is not None:
                continue
            priority = self.signature_checker.get_file_priority(disc.path)
            files.append((disc.path, priority))
            if len(files) >= 50000:
                break
        return files

    def _priority_value(self, priority: str) -> int:
        return {"high": 3, "medium": 2, "normal": 1, "low": 0}.get(priority, 1)

    def _scan_file(self, file_path: Path, max_size_mb: int, scan_large: bool) -> Optional[ThreatItem]:
        """Legacy single-file helper retained for direct unit tests."""
        try:
            size_mb = file_path.stat().st_size / (1024 * 1024)
            if size_mb > max_size_mb and not scan_large:
                return None

            use_cache = self.settings.scan_cache_enabled if self.settings else True
            yara_on = self.settings.yara_enabled if self.settings else True
            behav_on = self.settings.behavioral_enabled if self.settings else True
            sensitivity = self.settings.heuristic_sensitivity if self.settings else "medium"
            threat_type, reason = self.signature_checker.classify_threat(
                file_path,
                max_size_mb,
                use_cache=use_cache,
                yara_enabled=yara_on,
                behavioral_enabled=behav_on,
                heuristic_sensitivity=sensitivity,
            )

            if threat_type:
                threat = ThreatItem(
                    path=str(file_path),
                    threat_type=threat_type,
                    reason=reason,
                    severity="high" if threat_type == ThreatType.KNOWN else "medium",
                    action="detected",
                )
                if self.quarantine and self.quarantine.db:
                    self.quarantine.db.increment_stat("threats_blocked", 1)
                if (
                    self.quarantine
                    and self.settings
                    and self.settings.auto_quarantine
                    and threat_type == ThreatType.KNOWN
                ):
                    self.quarantine.quarantine(file_path, threat_type.value, reason)
                    threat.action = "quarantined"
                return threat
        except OSError as exc:
            logger.debug("File scan I/O skipped for %s: %s", file_path, exc)
        except Exception as exc:
            logger.warning("Unexpected error scanning %s: %s", file_path, exc)
        return None
