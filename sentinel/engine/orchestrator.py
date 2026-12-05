"""Scan orchestration coordinating traversal, cache, archives, bounded detectors, and verdicts."""

from __future__ import annotations

import hashlib
import logging
import os
import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from sentinel.engine.config import EngineConfig
from sentinel.engine.detection.base import Detector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    DetectorCapability,
    DetectorHealth,
    DetectorHealthState,
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    ProgressCallback,
    ScanProgress,
    ScanRequest,
    ScanResult,
    ScanStage,
    ScanSummary,
    Verdict,
)
from sentinel.engine.scanning.archive_scanner import ArchiveScanner
from sentinel.engine.scanning.cache import ScanCache
from sentinel.engine.scanning.file_identity import identify_file_type
from sentinel.engine.scanning.file_reader import FileSnapshot, read_snapshot_for_scan
from sentinel.engine.scanning.traversal import DiscoveredItem, iter_scan_targets
from sentinel.engine.scanning.workers import run_async_batch_pipeline, run_bounded_pipeline
from sentinel.engine.verdict import VerdictPolicy

logger = logging.getLogger("sentinel.engine")


class _DaemonTimeoutExecutor:
    """
    Lightweight reusable daemon thread pool for per-detector timeout enforcement.
    Because workers are daemon threads, an infinitely hung detector plugin cannot
    hang process shutdown, and normal short-lived calls pay minimal overhead.
    """

    def __init__(self, max_workers: int = 4) -> None:
        self._max_workers = max(2, int(max_workers))
        self._tasks: queue.Queue[Optional[tuple[Callable[[], Any], list[Any], list[Optional[BaseException]], threading.Event]]] = queue.Queue()
        self._workers: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._closed = False

    def _ensure_workers(self) -> None:
        if len(self._workers) >= self._max_workers or self._closed:
            return
        with self._lock:
            while len(self._workers) < self._max_workers and not self._closed:
                t = threading.Thread(
                    target=self._worker_loop,
                    name=f"sentinel-detector-worker-{len(self._workers)}",
                    daemon=True,
                )
                t.start()
                self._workers.append(t)

    def _worker_loop(self) -> None:
        while not self._closed:
            item = self._tasks.get()
            if item is None:
                return
            fn, result_box, exc_box, done_event = item
            try:
                result_box.append(fn())
            except BaseException as exc:  # pragma: no cover - captured onto caller
                exc_box[0] = exc
            finally:
                done_event.set()
                self._tasks.task_done()

    def run(self, fn: Callable[[], Any], *, timeout: float) -> Any:
        self._ensure_workers()
        result_box: list[Any] = []
        exc_box: list[Optional[BaseException]] = [None]
        done = threading.Event()
        self._tasks.put((fn, result_box, exc_box, done))
        if not done.wait(timeout):
            raise TimeoutError(f"Execution exceeded timeout of {timeout:.2f}s")
        if exc_box[0] is not None:
            raise exc_box[0]
        return result_box[0] if result_box else []

    def shutdown(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for _ in self._workers:
                self._tasks.put(None)
            self._workers.clear()


@dataclass
class _DetectorTelemetry:
    detector_id: str
    name: str
    version: str
    capabilities: tuple[str, ...]
    state: DetectorHealthState = DetectorHealthState.READY
    init_error: Optional[str] = None
    last_error: Optional[str] = None
    calls: int = 0
    detections: int = 0
    errors: int = 0
    timeouts: int = 0
    total_latency_ms: float = 0.0
    max_latency_ms: float = 0.0


def _detector_id_for(detector: Detector) -> str:
    return str(getattr(detector, "detector_id", None) or getattr(detector, "name", "unknown"))


def _detector_capabilities_for(detector: Detector) -> tuple[str, ...]:
    raw = getattr(detector, "capabilities", ()) or ()
    return tuple(str(c) for c in raw)


_DOC_EXTENSIONS = frozenset({
    ".pdf", ".doc", ".docx", ".docm", ".dotm", ".xls", ".xlsx", ".xlsm",
    ".ppt", ".pptx", ".pptm", ".rtf", ".one", ".onetoc2",
})
_SCRIPT_EXTENSIONS = frozenset({
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js",
    ".jse", ".py", ".sh", ".bash", ".hta", ".wsf", ".wsh", ".html", ".htm", ".svg", ".xml",
})
_SPECIALIZED_STATIC_CAPS = frozenset({
    DetectorCapability.STATIC_PE.value,
    DetectorCapability.STATIC_ELF.value,
    DetectorCapability.STATIC_DOCUMENT.value,
    DetectorCapability.STATIC_SCRIPT.value,
})


def _detector_applies(detector: Detector, context: FileContext) -> bool:
    """Magic-byte & structural short-circuiting so specialized parsers skip irrelevant formats."""
    caps = _detector_capabilities_for(detector)
    if not caps or not set(caps).issubset(_SPECIALIZED_STATIC_CAPS):
        return True
    ext = context.path.suffix.lower() if context.path else ""
    hdr = context.header or b""
    ftype = context.file_type
    if DetectorCapability.STATIC_PE.value in caps:
        return ftype in ("pe_executable", "mz_binary") or hdr.startswith(b"MZ")
    if DetectorCapability.STATIC_ELF.value in caps:
        return ftype == "elf_binary" or hdr.startswith(b"\x7fELF")
    if DetectorCapability.STATIC_DOCUMENT.value in caps:
        return (
            ftype in ("pdf_document", "ole_compound", "onenote_package", "zip_archive")
            or hdr.lstrip().startswith((b"%PDF-", b"{\\rtf"))
            or ext in _DOC_EXTENSIONS
        )
    if DetectorCapability.STATIC_SCRIPT.value in caps:
        return (
            ftype in ("script", "text")
            or hdr.startswith(b"#!")
            or ext in _SCRIPT_EXTENSIONS
        )
    return True


@dataclass(frozen=True)
class _PrefetchedItem:
    item: DiscoveredItem
    snap: Optional[FileSnapshot]
    io_error: Optional[str]
    started_at: float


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
        self._detectors_lock = threading.RLock()
        self._detectors: list[Detector] = []
        self._telemetry: dict[int, _DetectorTelemetry] = {}
        self._timeout_executor = _DaemonTimeoutExecutor(
            max_workers=max(4, int(config.default_max_workers) * 2)
        )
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

        for detector in detectors:
            self.register_detector(detector)

    @property
    def detectors(self) -> list[Detector]:
        with self._detectors_lock:
            return list(self._detectors)

    @detectors.setter
    def detectors(self, value: list[Detector]) -> None:
        with self._detectors_lock:
            self._detectors = []
            self._telemetry.clear()
            for det in value:
                self.register_detector(det)

    def register_detector(self, detector: Detector) -> None:
        det_id = _detector_id_for(detector)
        caps = _detector_capabilities_for(detector)
        rec = _DetectorTelemetry(
            detector_id=det_id,
            name=detector.name,
            version=detector.version,
            capabilities=caps,
            state=DetectorHealthState.READY,
        )
        init_fn = getattr(detector, "initialize", None)
        if callable(init_fn):
            try:
                init_fn()
            except Exception as exc:
                logger.warning("Detector %s initialize() failed: %s", detector.name, exc)
                rec.state = DetectorHealthState.FAILED
                rec.init_error = str(exc)
                rec.last_error = str(exc)
                rec.errors += 1

        with self._detectors_lock:
            self._detectors.append(detector)
            self._telemetry[id(detector)] = rec

    def remove_detector(self, name_or_id: str) -> bool:
        removed: list[Detector] = []
        with self._detectors_lock:
            remaining: list[Detector] = []
            for det in self._detectors:
                det_id = _detector_id_for(det)
                if det.name == name_or_id or det_id == name_or_id:
                    removed.append(det)
                    self._telemetry.pop(id(det), None)
                else:
                    remaining.append(det)
            self._detectors = remaining

        for det in removed:
            cleanup_fn = getattr(det, "cleanup", None)
            if callable(cleanup_fn):
                try:
                    cleanup_fn()
                except Exception as exc:
                    logger.debug("Detector %s cleanup() raised: %s", det.name, exc)
        return len(removed) > 0

    def reload_detectors(self) -> None:
        """Thread-safely reload all registered detectors that support live reload."""
        with self._detectors_lock:
            snapshot = list(self._detectors)

        for det in snapshot:
            reload_fn = getattr(det, "reload", None)
            if not callable(reload_fn):
                continue
            try:
                reload_fn()
                with self._detectors_lock:
                    rec = self._telemetry.get(id(det))
                    if rec is not None:
                        rec.init_error = None
                        if rec.state == DetectorHealthState.FAILED:
                            rec.state = DetectorHealthState.READY
            except Exception as exc:
                logger.warning("Detector %s reload() failed: %s", det.name, exc)
                with self._detectors_lock:
                    rec = self._telemetry.get(id(det))
                    if rec is not None:
                        rec.state = DetectorHealthState.DEGRADED
                        rec.last_error = f"reload failed: {exc}"
                        rec.errors += 1

    def get_detector_health(self) -> list[DetectorHealth]:
        """Return health & execution telemetry for all currently registered detectors."""
        with self._detectors_lock:
            items = [
                (det, self._telemetry.get(id(det)))
                for det in self._detectors
            ]

        snapshots: list[DetectorHealth] = []
        for det, rec in items:
            self_health: dict[str, Any] = {}
            health_fn = getattr(det, "health", None)
            if callable(health_fn):
                try:
                    raw_h = health_fn()
                    if isinstance(raw_h, dict):
                        self_health = raw_h
                except Exception as exc:
                    self_health = {"status": "failed", "error": str(exc)}

            det_id = _detector_id_for(det)
            state = rec.state if rec else DetectorHealthState.READY
            reported_status = str(self_health.get("status", "")).lower()
            if reported_status == "failed":
                state = DetectorHealthState.FAILED
            elif reported_status == "disabled":
                state = DetectorHealthState.DISABLED
            elif reported_status == "degraded" and state == DetectorHealthState.READY:
                state = DetectorHealthState.DEGRADED

            calls = rec.calls if rec else 0
            total_ms = rec.total_latency_ms if rec else 0.0
            avg_ms = (total_ms / calls) if calls > 0 else 0.0
            snapshots.append(
                DetectorHealth(
                    detector_id=det_id,
                    name=det.name,
                    version=det.version,
                    state=state,
                    capabilities=_detector_capabilities_for(det),
                    last_error=(rec.last_error if rec and rec.last_error else self_health.get("error")),
                    calls=calls,
                    detections=rec.detections if rec else 0,
                    errors=rec.errors if rec else 0,
                    timeouts=rec.timeouts if rec else 0,
                    total_latency_ms=round(total_ms, 3),
                    avg_latency_ms=round(avg_ms, 3),
                    max_latency_ms=round(rec.max_latency_ms if rec else 0.0, 3),
                    loaded_version=(
                        str(self_health.get("loaded_version"))
                        if self_health.get("loaded_version") is not None
                        else None
                    ),
                )
            )
        return snapshots

    def shutdown(self) -> None:
        """Clean up registered detectors and stop timeout worker threads."""
        with self._detectors_lock:
            snapshot = list(self._detectors)
        for det in snapshot:
            cleanup_fn = getattr(det, "cleanup", None)
            if callable(cleanup_fn):
                try:
                    cleanup_fn()
                except Exception as exc:
                    logger.debug("Detector %s cleanup() raised: %s", det.name, exc)
        self._timeout_executor.shutdown()

    def _definition_fingerprint(self) -> str:
        summary = self.definition_store.summary()
        raw = (
            f"{self.definition_store.version}|"
            f"{summary.get('sha256_count', 0)}|"
            f"{summary.get('yara_count', 0)}|"
            f"{summary.get('contextual_count', 0)}"
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _yara_digest(self) -> str:
        with self._detectors_lock:
            snapshot = list(self._detectors)
        digests = [
            str(getattr(d, "rules_digest", ""))
            for d in snapshot
            if getattr(d, "rules_digest", "")
        ]
        if not digests:
            return ""
        if len(digests) == 1:
            return digests[0]
        return hashlib.sha256("|".join(digests).encode("utf-8")).hexdigest()[:16]

    def _policy_signature(self, request: ScanRequest) -> str:
        with self._detectors_lock:
            snapshot = list(self._detectors)
        detector_sig = ",".join(
            f"{_detector_id_for(d)}:{d.version}" for d in snapshot
        )
        yara_dig = self._yara_digest()
        return (
            f"p={VerdictPolicy.version}|y={int(request.yara_enabled)}|"
            f"b={int(request.behavioral_enabled)}|s={request.heuristic_sensitivity}|"
            f"a={int(request.scan_archives)}|yd={yara_dig}|"
            f"dfp={self._definition_fingerprint()}|{detector_sig}"
        )

    def _run_detectors(
        self,
        context: FileContext,
        *,
        detector_timeout_seconds: float = 5.0,
    ) -> tuple[list[DetectionEvidence], list[str], list[str], dict[str, str], bool]:
        """
        Execute a thread-safe snapshot of registered detectors with bounded timeouts,
        cancellation checks, and structured telemetry capture.
        Returns (evidence, errors, detector_ids, detector_versions, cancelled_mid_run).
        """
        with self._detectors_lock:
            snapshot = list(self._detectors)

        evidence: list[DetectionEvidence] = []
        errors: list[str] = []
        detector_ids: list[str] = []
        detector_versions: dict[str, str] = {}
        cancelled_mid_run = False

        for detector in snapshot:
            if context.cancellation_token and context.cancellation_token.is_cancelled:
                cancelled_mid_run = True
                break

            if not _detector_applies(detector, context):
                continue

            det_id = _detector_id_for(detector)
            detector_ids.append(det_id)
            detector_versions[det_id] = detector.version

            with self._detectors_lock:
                rec = self._telemetry.get(id(detector))
                if rec is None:
                    rec = _DetectorTelemetry(
                        detector_id=det_id,
                        name=detector.name,
                        version=detector.version,
                        capabilities=_detector_capabilities_for(detector),
                    )
                    self._telemetry[id(detector)] = rec
                init_err = rec.init_error

            if init_err:
                errors.append(f"{detector.name}: initialization failed ({init_err})")
                continue

            t_det = time.perf_counter()
            try:
                hits = self._timeout_executor.run(
                    lambda d=detector, ctx=context: d.inspect(ctx),
                    timeout=detector_timeout_seconds,
                )
                elapsed_ms = (time.perf_counter() - t_det) * 1000.0
                hit_list = list(hits or [])
                evidence.extend(hit_list)
                with self._detectors_lock:
                    rec.calls += 1
                    rec.detections += len(hit_list)
                    rec.total_latency_ms += elapsed_ms
                    if elapsed_ms > rec.max_latency_ms:
                        rec.max_latency_ms = elapsed_ms
                if context.cancellation_token and context.cancellation_token.is_cancelled:
                    cancelled_mid_run = True
                    break
            except TimeoutError as exc:
                elapsed_ms = (time.perf_counter() - t_det) * 1000.0
                logger.warning(
                    "Detector %s timed out on %s: %s", detector.name, context.path, exc
                )
                msg = f"{detector.name}: timeout after {detector_timeout_seconds:.2f}s"
                errors.append(msg)
                with self._detectors_lock:
                    rec.calls += 1
                    rec.timeouts += 1
                    rec.errors += 1
                    rec.last_error = msg
                    rec.state = DetectorHealthState.DEGRADED
                    rec.total_latency_ms += elapsed_ms
                    if elapsed_ms > rec.max_latency_ms:
                        rec.max_latency_ms = elapsed_ms
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t_det) * 1000.0
                logger.warning("Detector %s failed on %s: %s", detector.name, context.path, exc)
                msg = f"{detector.name}: {exc}"
                errors.append(msg)
                with self._detectors_lock:
                    rec.calls += 1
                    rec.errors += 1
                    rec.last_error = str(exc)
                    rec.state = DetectorHealthState.DEGRADED
                    rec.total_latency_ms += elapsed_ms
                    if elapsed_ms > rec.max_latency_ms:
                        rec.max_latency_ms = elapsed_ms

        return evidence, errors, detector_ids, detector_versions, cancelled_mid_run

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
            ev, errs, _ids, _vers, cancelled = self._run_detectors(
                ctx, detector_timeout_seconds=request.detector_timeout_seconds
            )
            if cancelled:
                errs.append("Archive member inspection cancelled before all detectors finished.")
            return ev, errs
        except OSError as exc:
            logger.debug("Archive member inspection failed for %s: %s", member_path, exc)
            return [], [f"Archive member read failure: {exc}"]

    def _prefetch_discovered_item(
        self,
        item: DiscoveredItem,
        request: ScanRequest,
    ) -> _PrefetchedItem:
        t0 = time.perf_counter()
        token = request.cancellation_token
        if (token and token.is_cancelled) or item.direct_outcome is not None:
            return _PrefetchedItem(item=item, snap=None, io_error=None, started_at=t0)

        max_bytes = request.max_file_size_mb * 1024 * 1024
        try:
            snap = read_snapshot_for_scan(
                item.path,
                header_limit=8192,
                max_bytes=max_bytes,
                cancellation_token=token,
            )
            return _PrefetchedItem(item=item, snap=snap, io_error=None, started_at=t0)
        except OSError as exc:
            return _PrefetchedItem(item=item, snap=None, io_error=str(exc), started_at=t0)

    def inspect_discovered_item(
        self,
        item: DiscoveredItem,
        request: ScanRequest,
        *,
        definition_version: Optional[str] = None,
        definition_digest: Optional[str] = None,
        yara_digest: Optional[str] = None,
        policy_sig: Optional[str] = None,
    ) -> FileScanResult:
        prefetched = self._prefetch_discovered_item(item, request)
        return self.inspect_prefetched_item(
            prefetched,
            request,
            definition_version=definition_version,
            definition_digest=definition_digest,
            yara_digest=yara_digest,
            policy_sig=policy_sig,
        )

    def inspect_prefetched_item(
        self,
        prefetched: _PrefetchedItem,
        request: ScanRequest,
        *,
        definition_version: Optional[str] = None,
        definition_digest: Optional[str] = None,
        yara_digest: Optional[str] = None,
        policy_sig: Optional[str] = None,
    ) -> FileScanResult:
        item = prefetched.item
        t0 = prefetched.started_at
        token = request.cancellation_token
        stages_completed: list[str] = [ScanStage.DISCOVERY.value]
        stages_skipped: list[str] = []
        incomplete_reasons: list[str] = []

        def_version = definition_version or self.definition_store.version
        def_digest = definition_digest if definition_digest is not None else self._definition_fingerprint()
        yara_dig = yara_digest if yara_digest is not None else self._yara_digest()

        if token and token.is_cancelled:
            return FileScanResult(
                path=item.path,
                status=FileOutcome.CANCELLED,
                verdict=Verdict.UNKNOWN,
                reason="Scan cancelled.",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.CANCELLED,
                definition_version=def_version,
                definition_digest=def_digest,
                yara_digest=yara_dig,
                stages_completed=stages_completed,
                stages_skipped=[ScanStage.DETECTOR_INSPECTION.value],
                incomplete_reasons=["cancelled_before_read"],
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
                definition_version=def_version,
                definition_digest=def_digest,
                yara_digest=yara_dig,
                stages_completed=stages_completed,
                stages_skipped=[ScanStage.SNAPSHOT_READ.value, ScanStage.DETECTOR_INSPECTION.value],
                incomplete_reasons=[item.reason or item.direct_outcome.value],
            )

        max_bytes = request.max_file_size_mb * 1024 * 1024
        if prefetched.io_error is not None or prefetched.snap is None:
            err_text = prefetched.io_error or "Unknown read failure"
            return FileScanResult(
                path=item.path,
                status=FileOutcome.INACCESSIBLE,
                verdict=Verdict.UNKNOWN,
                size_bytes=item.size_bytes,
                error_message=err_text,
                reason=f"Read/open error: {err_text}",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.PARTIAL,
                definition_version=def_version,
                definition_digest=def_digest,
                yara_digest=yara_dig,
                stages_completed=stages_completed,
                stages_skipped=[ScanStage.SNAPSHOT_READ.value, ScanStage.DETECTOR_INSPECTION.value],
                incomplete_reasons=[f"inaccessible:{err_text}"],
            )
        snap = prefetched.snap

        if snap.exceeded_limit:
            reason = f"Exceeds size limit ({request.max_file_size_mb} MB)."
            return FileScanResult(
                path=item.path,
                status=FileOutcome.SKIPPED,
                verdict=Verdict.UNKNOWN,
                size_bytes=snap.size_bytes,
                reason=reason,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.PARTIAL,
                device_id=snap.device_id,
                inode=snap.inode,
                definition_version=def_version,
                definition_digest=def_digest,
                yara_digest=yara_dig,
                stages_completed=stages_completed,
                stages_skipped=[ScanStage.SNAPSHOT_READ.value, ScanStage.DETECTOR_INSPECTION.value],
                incomplete_reasons=["size_limit_exceeded"],
                resource_limits={"max_file_size_bytes": max_bytes, "actual_bytes": snap.size_bytes},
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
                definition_version=def_version,
                definition_digest=def_digest,
                yara_digest=yara_dig,
                stages_completed=stages_completed,
                stages_skipped=[ScanStage.DETECTOR_INSPECTION.value],
                incomplete_reasons=["cancelled_during_read"],
            )

        stages_completed.append(ScanStage.SNAPSHOT_READ.value)
        effective_policy_sig = policy_sig or self._policy_signature(request)

        file_type = identify_file_type(snap.header, item.path)
        stages_completed.append(ScanStage.FILE_IDENTITY.value)
        is_container_fn = getattr(self.archive_scanner, "is_container", None)
        is_archive = (
            bool(is_container_fn(item.path, file_type=file_type, header=snap.header))
            if callable(is_container_fn)
            else self.archive_scanner.supports_file_type(file_type)
        )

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
                definition_digest=def_digest,
                yara_digest=yara_dig,
                scan_profile=request.profile.value,
                is_archive=is_archive,
            )
            if cached is not None:
                cached.duration_ms = (time.perf_counter() - t0) * 1000.0
                cached.definition_version = def_version
                cached.definition_digest = def_digest
                cached.yara_digest = yara_dig
                cached.is_archive = is_archive
                cached.stages_completed = [
                    ScanStage.DISCOVERY.value,
                    ScanStage.SNAPSHOT_READ.value,
                    ScanStage.FILE_IDENTITY.value,
                    ScanStage.CACHE_LOOKUP.value,
                ]
                return cached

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

        evidence, detector_errors, detector_ids, detector_versions, cancelled_mid_run = (
            self._run_detectors(
                context, detector_timeout_seconds=request.detector_timeout_seconds
            )
        )
        stages_completed.append(ScanStage.DETECTOR_INSPECTION.value)

        if cancelled_mid_run:
            return FileScanResult(
                path=item.path,
                status=FileOutcome.CANCELLED,
                verdict=Verdict.UNKNOWN,
                file_type=file_type,
                size_bytes=snap.size_bytes,
                sha256=snap.sha256,
                evidence=evidence,
                reason="Scan cancelled during detector execution.",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
                inspection_complete=False,
                completeness=InspectionCompleteness.CANCELLED,
                detector_errors=detector_errors,
                device_id=snap.device_id,
                inode=snap.inode,
                definition_version=def_version,
                definition_digest=def_digest,
                yara_digest=yara_dig,
                detector_ids=detector_ids,
                detector_versions=detector_versions,
                stages_completed=stages_completed,
                incomplete_reasons=["cancelled_during_detectors"],
            )

        non_clean_archive_outcome: Optional[FileOutcome] = None
        archive_reason = ""
        archive_partial = False
        resource_limits: dict[str, Any] = {}

        if is_archive:
            if request.scan_archives:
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
                stages_completed.append(ScanStage.ARCHIVE_INSPECTION.value)
                if arc_outcome is not None:
                    evidence.extend(arc_outcome.evidence)
                    if arc_outcome.member_errors:
                        detector_errors.extend(arc_outcome.member_errors)
                    archive_partial = bool(arc_outcome.partial_scan or arc_outcome.skipped_entries > 0)
                    non_clean_archive_outcome = ArchiveScanner.map_non_clean_outcome(arc_outcome)
                    if arc_outcome.limit_exceeded:
                        resource_limits["archive_limit"] = arc_outcome.limit_exceeded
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
                    incomplete_reasons.extend(arc_outcome.uninspected_reasons)
            else:
                stages_skipped.append(ScanStage.ARCHIVE_INSPECTION.value)
                archive_partial = True
                archive_reason = "Archive scanning disabled by policy; container members uninspected."
                non_clean_archive_outcome = FileOutcome.UNSUPPORTED
                incomplete_reasons.append("archive_scanning_disabled")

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
                incomplete_reasons.append("file_mutated_during_scan")
        except OSError:
            identity_verified = False
            snapshot_consistent = False
            incomplete_reasons.append("file_vanished_during_scan")

        stages_completed.append(ScanStage.IDENTITY_REVALIDATION.value)

        consistent_evidence: list[DetectionEvidence] = []
        for ev in evidence:
            if (
                ev.file_hash
                and snap.sha256
                and not ev.metadata.get("archive_member")
                and ev.file_hash.lower() != snap.sha256.lower()
            ):
                snapshot_consistent = False
                msg = f"{ev.engine}: evidence hash {ev.file_hash} mismatches snapshot {snap.sha256}"
                detector_errors.append(msg)
                incomplete_reasons.append(msg)
            else:
                consistent_evidence.append(ev)

        evidence = consistent_evidence
        decision = VerdictPolicy.evaluate(evidence)
        stages_completed.append(ScanStage.VERDICT_EVALUATION.value)

        final_status = decision.status
        final_verdict = decision.verdict
        final_reason = decision.reason
        error_msg: Optional[str] = "; ".join(detector_errors) if detector_errors else None
        inspection_complete = True
        completeness = InspectionCompleteness.COMPLETE

        # Detector errors / timeouts must NEVER silently imply CLEAN
        if detector_errors:
            inspection_complete = False
            incomplete_reasons.extend(detector_errors)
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
            definition_version=def_version,
            definition_digest=def_digest,
            yara_digest=yara_dig,
            detector_ids=detector_ids,
            detector_versions=detector_versions,
            stages_completed=stages_completed,
            stages_skipped=stages_skipped,
            incomplete_reasons=list(dict.fromkeys(incomplete_reasons)),
            resource_limits=resource_limits,
            is_archive=is_archive,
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
                definition_digest=def_digest,
                yara_digest=yara_dig,
                scan_profile=request.profile.value,
                is_archive=is_archive,
            )

        return result

    def scan_buffer(
        self,
        data: bytes,
        *,
        filename: str = "buffer.bin",
        source: str = "memory",
        yara_enabled: bool = True,
        behavioral_enabled: bool = True,
        heuristic_sensitivity: str = "medium",
        detector_timeout_seconds: float = 5.0,
    ) -> FileScanResult:
        """Inspect an arbitrary in-memory buffer (e.g., AMSI stream or IPC payload) via active detectors."""
        t0 = time.perf_counter()
        virtual_path = Path(filename or "buffer.bin")
        sha256 = hashlib.sha256(data).hexdigest().lower()
        header = data[:8192]
        file_type = identify_file_type(header, virtual_path)
        def_version = self.definition_store.version
        def_digest = self._definition_fingerprint()
        yara_dig = self._yara_digest()

        ctx = FileContext(
            path=virtual_path,
            file_type=file_type,
            size_bytes=len(data),
            sha256=sha256,
            header=header,
            yara_enabled=yara_enabled,
            behavioral_enabled=behavioral_enabled,
            heuristic_sensitivity=heuristic_sensitivity,
            content=data,
            content_complete=True,
        )
        evidence, detector_errors, detector_ids, detector_versions, cancelled = self._run_detectors(
            ctx, detector_timeout_seconds=detector_timeout_seconds
        )
        decision = VerdictPolicy.evaluate(evidence)
        status = decision.status
        verdict = decision.verdict
        reason = decision.reason or f"Inspected in-memory buffer from {source}"
        completeness = InspectionCompleteness.COMPLETE
        inspection_complete = True
        if cancelled:
            status = FileOutcome.CANCELLED
            verdict = Verdict.UNKNOWN
            completeness = InspectionCompleteness.CANCELLED
            inspection_complete = False
        elif detector_errors:
            inspection_complete = False
            completeness = (
                InspectionCompleteness.FAILED
                if status == FileOutcome.CLEAN
                else InspectionCompleteness.PARTIAL
            )
            if status == FileOutcome.CLEAN:
                status = FileOutcome.ERROR
                verdict = Verdict.UNKNOWN

        return FileScanResult(
            path=virtual_path,
            status=status,
            verdict=verdict,
            file_type=file_type,
            size_bytes=len(data),
            sha256=sha256,
            evidence=evidence,
            reason=reason,
            error_message="; ".join(detector_errors) if detector_errors else None,
            cached=False,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            policy_version=decision.policy_version,
            inspection_complete=inspection_complete,
            completeness=completeness,
            detector_errors=detector_errors,
            file_identity_verified=True,
            snapshot_consistent=True,
            definition_version=def_version,
            definition_digest=def_digest,
            yara_digest=yara_dig,
            detector_ids=detector_ids,
            detector_versions=detector_versions,
            stages_completed=[
                ScanStage.FILE_IDENTITY.value,
                ScanStage.DETECTOR_INSPECTION.value,
                ScanStage.VERDICT_EVALUATION.value,
            ],
            incomplete_reasons=[f"source:{source}"] if not inspection_complete else [],
        )

    def scan(
        self,
        request: ScanRequest,
        *,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> ScanResult:
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()
        token = request.cancellation_token or CancellationToken()

        scan_definition_version = self.definition_store.version
        scan_definition_digest = self._definition_fingerprint()
        scan_yara_digest = self._yara_digest()
        with self._detectors_lock:
            det_versions = {
                _detector_id_for(d): d.version for d in self._detectors
            }

        summary = ScanSummary(
            engine_version=self.config.engine_version,
            definition_version=scan_definition_version,
            verdict_policy_version=VerdictPolicy.version,
            definition_digest=scan_definition_digest,
            yara_digest=scan_yara_digest,
            detector_versions=det_versions,
        )
        results: list[FileScanResult] = []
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
            for file_res in run_async_batch_pipeline(
                target_iter,
                lambda disc: self._prefetch_discovered_item(disc, request),
                lambda pref: self.inspect_prefetched_item(
                    pref,
                    request,
                    definition_version=scan_definition_version,
                    definition_digest=scan_definition_digest,
                    yara_digest=scan_yara_digest,
                    policy_sig=scan_policy_sig,
                ),
                max_workers=request.max_workers,
                io_workers=request.io_workers,
                batch_size=request.batch_size,
                queue_maxsize=request.queue_maxsize,
                cancellation_token=token,
                low_priority=request.low_priority,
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
