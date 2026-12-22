"""Core data contracts for Sentinel Core (PyQt-independent)."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

from sentinel.engine.config import (
    ARCHIVE_TIMEOUT_SECONDS_CEILING,
    ENGINE_VERSION,
    MAX_ARCHIVE_DEPTH_CEILING,
    MAX_ARCHIVE_ENTRIES_CEILING,
    MAX_ARCHIVE_EXPANDED_BYTES_CEILING,
    MAX_COMPRESSION_RATIO_CEILING,
    MAX_FILE_SIZE_MB_CEILING,
    MAX_WORKERS_CEILING,
    QUEUE_MAXSIZE_CEILING,
    clamp_float,
    clamp_int,
)


class ScanProfile(str, Enum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    CUSTOM = "custom"


class FileOutcome(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    TEST_ARTIFACT = "test_artifact"
    SKIPPED = "skipped"
    UNSUPPORTED = "unsupported"
    INACCESSIBLE = "inaccessible"
    ERROR = "error"
    CANCELLED = "cancelled"


class Verdict(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    TEST_ARTIFACT = "test_artifact"
    UNKNOWN = "unknown"


class InspectionCompleteness(str, Enum):
    """Explicit completeness classification for single files and batch scans."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class DetectorCapability(str, Enum):
    """Explicit capabilities declared by pluggable Sentinel detectors."""

    EXACT_HASH = "exact_hash"
    YARA = "yara"
    INDICATOR = "indicator"
    HEURISTIC = "heuristic"
    STATIC_PE = "static_pe"
    STATIC_ELF = "static_elf"
    STATIC_DOCUMENT = "static_document"
    STATIC_SCRIPT = "static_script"
    SIMILARITY = "similarity"
    ARCHIVE = "archive"
    BEHAVIORAL = "behavioral"
    CUSTOM = "custom"


class ProtectionState(str, Enum):
    """Honest overall protection health states derived from engine, definitions, and telemetry."""

    DISABLED = "disabled"
    STARTING = "starting"
    ACTIVE = "active"
    DEGRADED = "degraded"
    STOPPING = "stopping"
    FAILED = "failed"


@dataclass(frozen=True)
class ProtectionHealth:
    """Consolidated protection health report (Deep Implementation Plan §9)."""

    state: ProtectionState
    engine_version: str
    definition_version: str
    definition_freshness: str
    detectors_ready: int
    detectors_total: int
    degraded_detectors: list[str] = field(default_factory=list)
    failed_detectors: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    cache_entries: int = 0
    kernel_mode_verified: bool = False
    tamper_protection_enabled: bool = False
    self_defense_healthy: bool = True
    defender_parity_mode: str = "user_mode_bridge"
    stuck_detector_workers: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "engine_version": self.engine_version,
            "definition_version": self.definition_version,
            "definition_freshness": self.definition_freshness,
            "detectors_ready": self.detectors_ready,
            "detectors_total": self.detectors_total,
            "degraded_detectors": list(self.degraded_detectors),
            "failed_detectors": list(self.failed_detectors),
            "reasons": list(self.reasons),
            "cache_entries": self.cache_entries,
            "kernel_mode_verified": self.kernel_mode_verified,
            "tamper_protection_enabled": self.tamper_protection_enabled,
            "self_defense_healthy": self.self_defense_healthy,
            "defender_parity_mode": self.defender_parity_mode,
            "stuck_detector_workers": self.stuck_detector_workers,
        }


class DetectorHealthState(str, Enum):
    """Operational lifecycle state for a registered detector."""

    UNINITIALIZED = "uninitialized"
    READY = "ready"
    DEGRADED = "degraded"
    FAILED = "failed"
    DISABLED = "disabled"


class ScanStage(str, Enum):
    """Named inspection stages recorded for verdict explainability and completeness."""

    DISCOVERY = "discovery"
    SNAPSHOT_READ = "snapshot_read"
    CACHE_LOOKUP = "cache_lookup"
    FILE_IDENTITY = "file_identity"
    DETECTOR_INSPECTION = "detector_inspection"
    ARCHIVE_INSPECTION = "archive_inspection"
    IDENTITY_REVALIDATION = "identity_revalidation"
    VERDICT_EVALUATION = "verdict_evaluation"


class EvidenceStrength(str, Enum):
    """Distinguishes detection certainty qualitatively without fake probabilities."""

    WEAK_CONTEXT = "weak_context"
    MODERATE = "moderate"
    STRONG = "strong"
    DEFINITIVE = "definitive"


class CancellationToken:
    """Thread-safe cooperative cancellation token."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: Optional[float] = None) -> bool:
        return self._event.wait(timeout)


@dataclass(frozen=True)
class DetectorHealth:
    """Point-in-time health and execution metrics snapshot for a detector."""

    detector_id: str
    name: str
    version: str
    state: DetectorHealthState
    capabilities: tuple[str, ...] = ()
    last_error: Optional[str] = None
    calls: int = 0
    detections: int = 0
    errors: int = 0
    timeouts: int = 0
    total_latency_ms: float = 0.0
    avg_latency_ms: float = 0.0
    max_latency_ms: float = 0.0
    loaded_version: Optional[str] = None
    api_version: str = "2.0.0"
    trust_level: str = "builtin"

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector_id": self.detector_id,
            "name": self.name,
            "version": self.version,
            "api_version": self.api_version,
            "trust_level": self.trust_level,
            "state": self.state.value,
            "capabilities": list(self.capabilities),
            "last_error": self.last_error,
            "calls": self.calls,
            "detections": self.detections,
            "errors": self.errors,
            "timeouts": self.timeouts,
            "total_latency_ms": self.total_latency_ms,
            "avg_latency_ms": self.avg_latency_ms,
            "max_latency_ms": self.max_latency_ms,
            "loaded_version": self.loaded_version,
        }


@dataclass(frozen=True)
class DetectionEvidence:
    """Structured evidence produced by an individual detection module."""

    engine: str
    engine_version: str
    identifier: str
    category: str
    strength: EvidenceStrength
    description: str
    file_hash: Optional[str] = None
    source: Optional[str] = None
    definition_version: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
    detector_id: Optional[str] = None
    detector_version: Optional[str] = None
    detector_trust: str = "unknown"
    confidence: str = "unknown"
    validation_tier: Optional[str] = None
    definition_id: Optional[str] = None
    reference: Optional[str] = None

    @property
    def provenance_complete(self) -> bool:
        """Whether this evidence identifies its detector and definition origin."""
        return bool(
            (self.detector_id or self.engine)
            and (self.detector_version or self.engine_version)
            and self.detector_trust in {"builtin", "trusted", "verified"}
            and self.source
            and (self.definition_id or self.identifier)
        )


@dataclass
class ScanRequest:
    """Scan configuration with enforced safety bounds."""

    target: Path | str | Sequence[Path | str]
    profile: ScanProfile | str = ScanProfile.STANDARD
    max_file_size_mb: int = 100
    scan_large_files: bool = False
    max_archive_depth: int = 3
    max_archive_expanded_bytes: int = 64 * 1024 * 1024
    max_archive_entries: int = 250
    max_compression_ratio: float = 50.0
    archive_timeout_seconds: float = 10.0
    detector_timeout_seconds: float = 5.0
    scan_archives: bool = True
    exclusions: list[str] = field(default_factory=list)
    excluded_extensions: list[str] = field(default_factory=list)
    yara_enabled: bool = True
    behavioral_enabled: bool = True
    heuristic_sensitivity: str = "medium"
    max_workers: int = 4
    io_workers: int = 2
    batch_size: int = 16
    low_priority: bool = False
    queue_maxsize: int = 256
    use_cache: bool = True
    cancellation_token: Optional[CancellationToken] = None

    def __post_init__(self) -> None:
        if isinstance(self.profile, str):
            try:
                self.profile = ScanProfile(self.profile.lower())
            except ValueError:
                self.profile = ScanProfile.STANDARD

        # Even if scan_large_files is True, hard ceiling remains enforced.
        requested_mb = MAX_FILE_SIZE_MB_CEILING if self.scan_large_files else self.max_file_size_mb
        self.max_file_size_mb = clamp_int(requested_mb, 1, MAX_FILE_SIZE_MB_CEILING)
        self.max_archive_depth = clamp_int(
            self.max_archive_depth, 1, MAX_ARCHIVE_DEPTH_CEILING
        )
        self.max_archive_expanded_bytes = clamp_int(
            self.max_archive_expanded_bytes,
            1024 * 1024,
            MAX_ARCHIVE_EXPANDED_BYTES_CEILING,
        )
        self.max_archive_entries = clamp_int(
            self.max_archive_entries, 1, MAX_ARCHIVE_ENTRIES_CEILING
        )
        self.max_compression_ratio = clamp_float(
            self.max_compression_ratio, 2.0, MAX_COMPRESSION_RATIO_CEILING
        )
        self.archive_timeout_seconds = clamp_float(
            self.archive_timeout_seconds, 0.5, ARCHIVE_TIMEOUT_SECONDS_CEILING
        )
        self.detector_timeout_seconds = clamp_float(
            self.detector_timeout_seconds, 0.02, 60.0
        )
        self.max_workers = clamp_int(self.max_workers, 1, MAX_WORKERS_CEILING)
        self.io_workers = clamp_int(self.io_workers, 1, MAX_WORKERS_CEILING)
        self.batch_size = clamp_int(self.batch_size, 1, 128)
        self.queue_maxsize = clamp_int(self.queue_maxsize, 8, QUEUE_MAXSIZE_CEILING)

        sens = str(self.heuristic_sensitivity).lower()
        self.heuristic_sensitivity = sens if sens in ("low", "medium", "high") else "medium"
        self.excluded_extensions = [
            (e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}")
            for e in self.excluded_extensions
            if e and e.strip()
        ]
        if self.cancellation_token is None:
            self.cancellation_token = CancellationToken()

    @property
    def targets(self) -> list[Path]:
        if isinstance(self.target, (str, Path)):
            return [Path(self.target)]
        return [Path(p) for p in self.target]


@dataclass
class FileScanResult:
    """Outcome and explainable evidence for a single scanned item."""

    path: Path
    status: FileOutcome
    verdict: Verdict
    file_type: str = "unknown"
    size_bytes: int = 0
    sha256: Optional[str] = None
    evidence: list[DetectionEvidence] = field(default_factory=list)
    reason: str = ""
    error_message: Optional[str] = None
    cached: bool = False
    duration_ms: float = 0.0
    policy_version: str = "1.0.0"
    inspection_complete: bool = True
    completeness: InspectionCompleteness = InspectionCompleteness.COMPLETE
    detector_errors: list[str] = field(default_factory=list)
    file_identity_verified: bool = True
    snapshot_consistent: bool = True
    device_id: Optional[int] = None
    inode: Optional[int] = None
    definition_version: str = "0.0.0"
    definition_digest: str = ""
    yara_digest: str = ""
    detector_ids: list[str] = field(default_factory=list)
    detector_versions: dict[str, str] = field(default_factory=dict)
    stages_completed: list[str] = field(default_factory=list)
    stages_skipped: list[str] = field(default_factory=list)
    incomplete_reasons: list[str] = field(default_factory=list)
    resource_limits: dict[str, Any] = field(default_factory=dict)
    is_archive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "status": self.status.value,
            "verdict": self.verdict.value,
            "file_type": self.file_type,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "reason": self.reason,
            "error_message": self.error_message,
            "cached": self.cached,
            "duration_ms": round(self.duration_ms, 3),
            "policy_version": self.policy_version,
            "inspection_complete": self.inspection_complete,
            "completeness": self.completeness.value,
            "detector_errors": list(self.detector_errors),
            "file_identity_verified": self.file_identity_verified,
            "snapshot_consistent": self.snapshot_consistent,
            "definition_version": self.definition_version,
            "definition_digest": self.definition_digest,
            "yara_digest": self.yara_digest,
            "detector_ids": list(self.detector_ids),
            "detector_versions": dict(self.detector_versions),
            "stages_completed": list(self.stages_completed),
            "stages_skipped": list(self.stages_skipped),
            "incomplete_reasons": list(self.incomplete_reasons),
            "resource_limits": dict(self.resource_limits),
            "is_archive": self.is_archive,
            "evidence": [
                {
                    "engine": ev.engine,
                    "engine_version": ev.engine_version,
                    "identifier": ev.identifier,
                    "category": ev.category,
                    "strength": ev.strength.value,
                    "description": ev.description,
                    "file_hash": ev.file_hash,
                    "source": ev.source,
                    "definition_version": ev.definition_version,
                    "metadata": ev.metadata,
                    "detector_id": ev.detector_id,
                    "detector_version": ev.detector_version,
                    "detector_trust": ev.detector_trust,
                    "confidence": ev.confidence,
                    "validation_tier": ev.validation_tier,
                    "definition_id": ev.definition_id,
                    "reference": ev.reference,
                }
                for ev in self.evidence
            ],
        }


@dataclass
class ScanProgress:
    """Progress notification payload delivered without Qt signals."""

    processed: int
    total_discovered: Optional[int]
    current_file: str
    percent: int


ProgressCallback = Callable[[ScanProgress], None]


@dataclass
class ScanSummary:
    """Aggregate summary strictly accounting for every encountered file and completeness."""

    total_seen: int = 0
    scanned: int = 0
    clean: int = 0
    malicious: int = 0
    suspicious: int = 0
    test_artifact: int = 0
    skipped: int = 0
    unsupported: int = 0
    inaccessible: int = 0
    error: int = 0
    cancelled: int = 0
    cached_hits: int = 0
    incomplete: int = 0
    detector_error_files: int = 0
    scan_cancelled: bool = False
    duration_seconds: float = 0.0
    engine_version: str = ENGINE_VERSION
    definition_version: str = "0.0.0"
    verdict_policy_version: str = "1.0.0"
    definition_digest: str = ""
    yara_digest: str = ""
    detector_versions: dict[str, str] = field(default_factory=dict)
    incomplete_reason_counts: dict[str, int] = field(default_factory=dict)

    def _add_incomplete_reason(self, reason: str) -> None:
        key = (reason or "").strip() or "unspecified"
        if len(key) > 96:
            key = key[:93] + "..."
        self.incomplete_reason_counts[key] = self.incomplete_reason_counts.get(key, 0) + 1

    def record_result(self, item: FileScanResult) -> None:
        self.total_seen += 1
        if item.cached:
            self.cached_hits += 1
        if not item.inspection_complete or item.completeness != InspectionCompleteness.COMPLETE:
            self.incomplete += 1
            if item.incomplete_reasons:
                for reason in item.incomplete_reasons:
                    self._add_incomplete_reason(str(reason))
            elif item.reason:
                self._add_incomplete_reason(str(item.reason))
            else:
                self._add_incomplete_reason(item.status.value)
        if item.detector_errors:
            self.detector_error_files += 1

        if item.status == FileOutcome.CLEAN:
            self.scanned += 1
            self.clean += 1
        elif item.status == FileOutcome.MALICIOUS:
            self.scanned += 1
            self.malicious += 1
        elif item.status == FileOutcome.SUSPICIOUS:
            self.scanned += 1
            self.suspicious += 1
        elif item.status == FileOutcome.TEST_ARTIFACT:
            self.scanned += 1
            self.test_artifact += 1
        elif item.status == FileOutcome.SKIPPED:
            self.skipped += 1
        elif item.status == FileOutcome.UNSUPPORTED:
            self.unsupported += 1
        elif item.status == FileOutcome.INACCESSIBLE:
            self.inaccessible += 1
        elif item.status == FileOutcome.ERROR:
            self.error += 1
        elif item.status == FileOutcome.CANCELLED:
            self.cancelled += 1

    @property
    def threats_found(self) -> int:
        return self.malicious + self.suspicious + self.test_artifact

    @property
    def inspection_complete(self) -> bool:
        return (
            not self.scan_cancelled
            and self.incomplete == 0
            and self.error == 0
            and self.inaccessible == 0
            and self.unsupported == 0
            and self.cancelled == 0
            and self.detector_error_files == 0
        )

    @property
    def completeness(self) -> InspectionCompleteness:
        if self.cancelled > 0 or self.scan_cancelled:
            return InspectionCompleteness.CANCELLED
        if self.error > 0 and self.scanned == 0:
            return InspectionCompleteness.FAILED
        if not self.inspection_complete:
            return InspectionCompleteness.PARTIAL
        return InspectionCompleteness.COMPLETE

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_seen": self.total_seen,
            "scanned": self.scanned,
            "clean": self.clean,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "test_artifact": self.test_artifact,
            "skipped": self.skipped,
            "unsupported": self.unsupported,
            "inaccessible": self.inaccessible,
            "error": self.error,
            "cancelled": self.cancelled,
            "cached_hits": self.cached_hits,
            "incomplete": self.incomplete,
            "detector_error_files": self.detector_error_files,
            "threats_found": self.threats_found,
            "inspection_complete": self.inspection_complete,
            "completeness": self.completeness.value,
            "scan_cancelled": self.scan_cancelled,
            "incomplete_reason_counts": dict(self.incomplete_reason_counts),
            "duration_seconds": round(self.duration_seconds, 4),
            "engine_version": self.engine_version,
            "definition_version": self.definition_version,
            "definition_digest": self.definition_digest,
            "yara_digest": self.yara_digest,
            "verdict_policy_version": self.verdict_policy_version,
            "detector_versions": dict(self.detector_versions),
        }


@dataclass
class ScanResult:
    """Top-level result returned by SentinelEngine.scan()."""

    request: ScanRequest
    summary: ScanSummary
    files: list[FileScanResult] = field(default_factory=list)
    cancelled: bool = False
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "cancelled": self.cancelled,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat(),
            "summary": self.summary.to_dict(),
            "files": [f.to_dict() for f in self.files],
        }
