"""Scan orchestration coordinating traversal, cache, archives, detectors, and verdicts."""

from __future__ import annotations

import hashlib
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.engine.config import EngineConfig
from sentinel.engine.detection.base import Detector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    ProgressCallback,
    ScanProgress,
    ScanRequest,
    ScanResult,
    ScanSummary,
    Verdict,
)
from sentinel.engine.scanning.archive_scanner import ArchiveScanner
from sentinel.engine.scanning.cache import ScanCache
from sentinel.engine.scanning.file_identity import identify_file_type
from sentinel.engine.scanning.file_reader import read_snapshot_for_scan
from sentinel.engine.scanning.traversal import DiscoveredItem, iter_scan_targets
from sentinel.engine.scanning.workers import run_bounded_pipeline
from sentinel.engine.verdict import VerdictPolicy

logger = logging.getLogger("sentinel.engine")


class ScanOrchestrator:
    """Coordinates streaming discovery, bounded scanning, archive inspection, caching, and verdicts."""

    def __init__(
        self,
        *,
        config: EngineConfig,
        definition_store: DefinitionStore,
        detectors: list[Detector],
        cache: ScanCache,
        archive_scanner: Optional[ArchiveScanner] = None,
        system_exclusions: Optional[list[Path]] = None,
    ) -> None:
        self.config = config
        self.definition_store = definition_store
        self.detectors = list(detectors)
        self.cache = cache
        self.archive_scanner = archive_scanner or ArchiveScanner()
        self.system_exclusions = list(system_exclusions or [])
        for db_file in (definition_store.db_path, cache.db_path):
            self.system_exclusions.extend(
                [
                    db_file,
                    Path(f"{db_file}-wal"),
                    Path(f"{db_file}-shm"),
                    Path(f"{db_file}-journal"),
                ]
            )
        hmac_key = getattr(cache, "hmac_key_path", None)
        if hmac_key is not None:
            self.system_exclusions.append(Path(hmac_key))

    def register_detector(self, detector: Detector) -> None:
        self.detectors.append(detector)

    def remove_detector(self, name: str) -> bool:
        before = len(self.detectors)
        self.detectors = [d for d in self.detectors if d.name != name]
        return len(self.detectors) < before

    def _definition_fingerprint(self) -> str:
        summary = self.definition_store.summary()
        raw = (
            f"{self.definition_store.version}|"
            f"{summary.get('sha256_count', 0)}|"
            f"{summary.get('yara_count', 0)}|"
            f"{summary.get('indicator_count', 0)}"
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _policy_signature(self, request: ScanRequest) -> str:
        detector_sig = ",".join(f"{d.name}:{d.version}" for d in self.detectors)
        return (
            f"p={VerdictPolicy.version}|y={int(request.yara_enabled)}|"
            f"b={int(request.behavioral_enabled)}|s={request.heuristic_sensitivity}|"
            f"a={int(request.scan_archives)}|dfp={self._definition_fingerprint()}|{detector_sig}"
        )

    def _run_detectors(self, context: FileContext) -> tuple[list[DetectionEvidence], list[str]]:
        evidence: list[DetectionEvidence] = []
        errors: list[str] = []
        for detector in self.detectors:
            if context.cancellation_token and context.cancellation_token.is_cancelled:
                break
            try:
                evidence.extend(detector.inspect(context))
            except Exception as exc:
                logger.warning("Detector %s failed on %s: %s", detector.name, context.path, exc)
                errors.append(f"{detector.name}: {exc}")
        return evidence, errors

    def _inspect_archive_member(
        self, member_path: Path, request: ScanRequest
    ) -> tuple[list[DetectionEvidence], list[str]]:
        try:
            snap = read_snapshot_for_scan(
                member_path, cancellation_token=request.cancellation_token
            )
            if snap.cancelled:
                return [], ["Archive member scan cancelled."]
            if not snap.identity_verified:
                return [], ["Archive member changed on disk while scanning."]
            file_type = identify_file_type(snap.header, member_path)
            ctx = FileContext(
                path=member_path,
                file_type=file_type,
                size_bytes=snap.size_bytes,
                sha256=snap.sha256,
                header=snap.header,
                yara_enabled=request.yara_enabled,
                behavioral_enabled=request.behavioral_enabled,
                heuristic_sensitivity=request.heuristic_sensitivity,
                cancellation_token=request.cancellation_token,
                content=snap.content,
                content_complete=snap.content_complete,
                device_id=snap.device_id,
                inode=snap.inode,
                mtime_ns=snap.mtime_ns,
            )
            return self._run_detectors(ctx)
        except OSError as exc:
            logger.debug("Archive member inspection failed for %s: %s", member_path, exc)
            return [], [f"Archive member read failure: {exc}"]

    def inspect_discovered_item(
        self,
        item: DiscoveredItem,
        request: ScanRequest,
        *,
        definition_version: Optional[str] = None,
        policy_sig: Optional[str] = None,
    ) -> FileScanResult:
        t0 = time.perf_counter()
        token = request.cancellation_token

        if token and token.is_cancelled:
            return FileScanResult(
                path=item.path,
                status=FileOutcome.CANCELLED,
                verdict=Verdict.UNKNOWN,
                reason="Scan cancelled.",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.CANCELLED,
            )

        if item.direct_outcome is not None:
            comp = (
                InspectionCompleteness.FAILED
                if item.direct_outcome == FileOutcome.ERROR
                else InspectionCompleteness.PARTIAL
            )
            return FileScanResult(
                path=item.path,
                status=item.direct_outcome,
                verdict=Verdict.UNKNOWN,
                size_bytes=item.size_bytes,
                reason=item.reason,
                error_message=item.reason if item.direct_outcome in (FileOutcome.INACCESSIBLE, FileOutcome.ERROR) else None,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=comp,
                device_id=item.device_id or None,
                inode=item.inode or None,
            )

        max_bytes = request.max_file_size_mb * 1024 * 1024
        try:
            snap = read_snapshot_for_scan(
                item.path,
                header_limit=8192,
                max_bytes=max_bytes,
                cancellation_token=token,
            )
        except OSError as exc:
            return FileScanResult(
                path=item.path,
                status=FileOutcome.INACCESSIBLE,
                verdict=Verdict.UNKNOWN,
                size_bytes=item.size_bytes,
                error_message=str(exc),
                reason=f"Read/open error: {exc}",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.PARTIAL,
            )

        if snap.exceeded_limit:
            return FileScanResult(
                path=item.path,
                status=FileOutcome.SKIPPED,
                verdict=Verdict.UNKNOWN,
                size_bytes=snap.size_bytes,
                reason=f"Exceeds size limit ({request.max_file_size_mb} MB).",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.PARTIAL,
                device_id=snap.device_id,
                inode=snap.inode,
            )

        if snap.cancelled or (token and token.is_cancelled):
            return FileScanResult(
                path=item.path,
                status=FileOutcome.CANCELLED,
                verdict=Verdict.UNKNOWN,
                size_bytes=snap.size_bytes,
                sha256=snap.sha256,
                reason="Scan cancelled.",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.CANCELLED,
                device_id=snap.device_id,
                inode=snap.inode,
            )

        def_version = definition_version or self.definition_store.version
        effective_policy_sig = policy_sig or self._policy_signature(request)

        if request.use_cache and snap.identity_verified:
            cached = self.cache.lookup(
                path=item.path,
                size_bytes=snap.size_bytes,
                mtime_ns=snap.mtime_ns,
                sha256=snap.sha256,
                engine_version=self.config.engine_version,
                definition_version=def_version,
                policy_sig=effective_policy_sig,
                device_id=snap.device_id,
                inode=snap.inode,
            )
            if cached is not None:
                cached.duration_ms = (time.perf_counter() - t0) * 1000.0
                return cached

        file_type = identify_file_type(snap.header, item.path)
        context = FileContext(
            path=item.path,
            file_type=file_type,
            size_bytes=snap.size_bytes,
            sha256=snap.sha256,
            header=snap.header,
            yara_enabled=request.yara_enabled,
            behavioral_enabled=request.behavioral_enabled,
            heuristic_sensitivity=request.heuristic_sensitivity,
            cancellation_token=token,
            content=snap.content,
            content_complete=snap.content_complete,
            device_id=snap.device_id,
            inode=snap.inode,
            mtime_ns=snap.mtime_ns,
        )

        evidence, detector_errors = self._run_detectors(context)
        non_clean_archive_outcome: Optional[FileOutcome] = None
        archive_reason = ""
        archive_partial = False

        if request.scan_archives and file_type in ("zip_archive", "7z_archive", "rar_archive"):
            arc_outcome = self.archive_scanner.scan_archive(
                item.path,
                file_type,
                lambda p: self._inspect_archive_member(p, request),
                max_depth=request.max_archive_depth,
                max_expanded_bytes=request.max_archive_expanded_bytes,
                max_entries=request.max_archive_entries,
                max_compression_ratio=request.max_compression_ratio,
                timeout_seconds=request.archive_timeout_seconds,
                cancellation_token=token,
            )
            if arc_outcome is not None:
                evidence.extend(arc_outcome.evidence)
                if arc_outcome.member_errors:
                    detector_errors.extend(arc_outcome.member_errors)
                archive_partial = bool(arc_outcome.partial_scan or arc_outcome.skipped_entries > 0)
                non_clean_archive_outcome = ArchiveScanner.map_non_clean_outcome(arc_outcome)
                if arc_outcome.corrupt_error:
                    archive_reason = arc_outcome.corrupt_error
                elif arc_outcome.member_errors:
                    archive_reason = "; ".join(arc_outcome.member_errors)
                elif arc_outcome.unsupported_reason:
                    archive_reason = arc_outcome.unsupported_reason
                elif arc_outcome.limit_exceeded:
                    archive_reason = arc_outcome.limit_exceeded
                elif arc_outcome.uninspected_reasons:
                    archive_reason = "; ".join(arc_outcome.uninspected_reasons)

        # Revalidate file identity and detector hash consistency after detectors finish
        identity_verified = snap.identity_verified
        snapshot_consistent = snap.identity_verified
        try:
            post_st = os.lstat(item.path)
            if (
                post_st.st_dev != snap.device_id
                or post_st.st_ino != snap.inode
                or post_st.st_size != snap.size_bytes
                or post_st.st_mtime_ns != snap.mtime_ns
            ):
                identity_verified = False
                snapshot_consistent = False
        except OSError:
            identity_verified = False
            snapshot_consistent = False

        consistent_evidence: list[DetectionEvidence] = []
        for ev in evidence:
            if (
                ev.file_hash
                and snap.sha256
                and not ev.metadata.get("archive_member")
                and ev.file_hash.lower() != snap.sha256.lower()
            ):
                snapshot_consistent = False
                detector_errors.append(
                    f"{ev.engine}: evidence hash {ev.file_hash} mismatches snapshot {snap.sha256}"
                )
            else:
                consistent_evidence.append(ev)

        evidence = consistent_evidence
        decision = VerdictPolicy.evaluate(evidence)
        final_status = decision.status
        final_verdict = decision.verdict
        final_reason = decision.reason
        error_msg: Optional[str] = "; ".join(detector_errors) if detector_errors else None
        inspection_complete = True
        completeness = InspectionCompleteness.COMPLETE

        # Detector errors must NEVER silently imply CLEAN
        if detector_errors:
            inspection_complete = False
            if final_status == FileOutcome.CLEAN:
                final_status = FileOutcome.ERROR
                final_verdict = Verdict.UNKNOWN
                completeness = InspectionCompleteness.FAILED
                final_reason = f"Inspection failed due to detector error(s): {error_msg}"
            else:
                completeness = InspectionCompleteness.PARTIAL

        # Unsupported/corrupt/partial archive must NOT silently look COMPLETE/CLEAN
        if final_status == FileOutcome.CLEAN and non_clean_archive_outcome is not None:
            final_status = non_clean_archive_outcome
            final_verdict = Verdict.UNKNOWN
            final_reason = archive_reason or "Archive inspection incomplete."
            inspection_complete = False
            completeness = (
                InspectionCompleteness.FAILED
                if non_clean_archive_outcome == FileOutcome.ERROR
                else InspectionCompleteness.PARTIAL
            )
            if non_clean_archive_outcome == FileOutcome.ERROR:
                error_msg = archive_reason
        elif non_clean_archive_outcome is not None or archive_partial:
            inspection_complete = False
            if completeness == InspectionCompleteness.COMPLETE:
                completeness = InspectionCompleteness.PARTIAL

        if not identity_verified or not snapshot_consistent:
            inspection_complete = False
            if final_status == FileOutcome.CLEAN:
                final_status = FileOutcome.ERROR
                final_verdict = Verdict.UNKNOWN
                completeness = InspectionCompleteness.FAILED
                final_reason = "File changed on disk during inspection (snapshot consistency check failed)."
                if not error_msg:
                    error_msg = final_reason
            elif completeness == InspectionCompleteness.COMPLETE:
                completeness = InspectionCompleteness.PARTIAL

        result = FileScanResult(
            path=item.path,
            status=final_status,
            verdict=final_verdict,
            file_type=file_type,
            size_bytes=snap.size_bytes,
            sha256=snap.sha256,
            evidence=evidence,
            reason=final_reason,
            error_message=error_msg,
            cached=False,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            policy_version=decision.policy_version,
            inspection_complete=inspection_complete,
            completeness=completeness,
            detector_errors=detector_errors,
            file_identity_verified=identity_verified,
            snapshot_consistent=snapshot_consistent,
            device_id=snap.device_id,
            inode=snap.inode,
        )

        if (
            request.use_cache
            and inspection_complete
            and identity_verified
            and snapshot_consistent
            and not detector_errors
        ):
            self.cache.store(
                result,
                mtime_ns=snap.mtime_ns,
                engine_version=self.config.engine_version,
                definition_version=def_version,
                policy_sig=effective_policy_sig,
                device_id=snap.device_id,
                inode=snap.inode,
            )

        return result

    def scan(
        self,
        request: ScanRequest,
        *,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> ScanResult:
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()
        token = request.cancellation_token or CancellationToken()

# Definition and policy metadata are immutable for this scan. Compute once,
        # rather than querying the definition database for every file.
        scan_definition_version = self.definition_store.version
        summary = ScanSummary(
            engine_version=self.config.engine_version,
            definition_version=scan_definition_version,
            verdict_policy_version=VerdictPolicy.version,
        )
        results: list[FileScanResult] = []

        # Capture the definition/policy fingerprint once for the entire batch.
        scan_policy_sig = self._policy_signature(request)

        target_iter = iter_scan_targets(
            request.targets,
            exclusions=request.exclusions,
            excluded_extensions=request.excluded_extensions,
            system_exclusions=self.system_exclusions,
            cancellation_token=token,
        )

        processed = 0
        self.cache.begin_batch()
        try:
            for file_res in run_bounded_pipeline(
                target_iter,
                lambda disc: self.inspect_discovered_item(
                    disc,
                    request,
                    definition_version=scan_definition_version,
                    policy_sig=scan_policy_sig,
                ),
                max_workers=request.max_workers,
                queue_maxsize=request.queue_maxsize,
                cancellation_token=token,
            ):
                results.append(file_res)
                summary.record_result(file_res)
                processed += 1
                if progress_callback is not None:
                    try:
                        progress_callback(
                            ScanProgress(
                                processed=processed,
                                total_discovered=None,
                                current_file=str(file_res.path),
                                percent=min(99, processed % 100),
                            )
                        )
                    except Exception as exc:  # pragma: no cover
                        logger.debug("Progress callback raised: %s", exc)
        finally:
            self.cache.end_batch()

        finished_at = datetime.now(timezone.utc)
        summary.scan_cancelled = token.is_cancelled
        summary.duration_seconds = max(0.0, time.perf_counter() - t0)
        if progress_callback is not None:
            try:
                progress_callback(
                    ScanProgress(
                        processed=processed,
                        total_discovered=processed,
                        current_file="Scan complete" if not token.is_cancelled else "Scan cancelled",
                        percent=100,
                    )
                )
            except Exception:
                pass

        return ScanResult(
            request=request,
            summary=summary,
            files=results,
            cancelled=token.is_cancelled,
            started_at=started_at,
            finished_at=finished_at,
        )
