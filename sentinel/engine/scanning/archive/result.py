"""Structured entry-level and aggregate outcomes for modular archive scanning."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from sentinel.engine.models import DetectionEvidence, FileOutcome


class EntryOutcomeStatus(str, Enum):
    """Per-entry inspection disposition inside an archive or container."""

    SCANNED = "scanned"
    DETECTED = "detected"
    ENCRYPTED = "encrypted"
    UNSUPPORTED = "unsupported"
    CORRUPT = "corrupt"
    SKIPPED = "skipped"
    LIMIT_REACHED = "limit_reached"
    ERROR = "error"


@dataclass
class EntryResult:
    """Recorded inspection outcome for an individual container entry."""

    name: str
    status: EntryOutcomeStatus
    size_bytes: int = 0
    detail: Optional[str] = None
    plugin_id: Optional[str] = None


@dataclass
class ArchiveScanOutcome:
    """Aggregated outcome from inspecting a container archive."""

    evidence: list[DetectionEvidence] = field(default_factory=list)
    entries_scanned: int = 0
    encrypted_entries: int = 0
    skipped_entries: int = 0
    partial_scan: bool = False
    uninspected_reasons: list[str] = field(default_factory=list)
    unsupported_reason: Optional[str] = None
    corrupt_error: Optional[str] = None
    limit_exceeded: Optional[str] = None
    member_errors: list[str] = field(default_factory=list)
    entry_results: list[EntryResult] = field(default_factory=list)
    plugin_id: Optional[str] = None

    def merge(self, nested: ArchiveScanOutcome) -> None:
        """Merge a nested container's outcome into this parent outcome."""
        self.evidence.extend(nested.evidence)
        self.entries_scanned += nested.entries_scanned
        self.encrypted_entries += nested.encrypted_entries
        self.skipped_entries += nested.skipped_entries
        self.entry_results.extend(nested.entry_results)
        if nested.partial_scan:
            self.partial_scan = True
        self.uninspected_reasons.extend(nested.uninspected_reasons)
        self.member_errors.extend(nested.member_errors)
        if nested.corrupt_error and not self.corrupt_error:
            self.corrupt_error = nested.corrupt_error
        if nested.limit_exceeded and not self.limit_exceeded:
            self.limit_exceeded = nested.limit_exceeded
        if nested.unsupported_reason and not self.unsupported_reason:
            self.unsupported_reason = nested.unsupported_reason

    def to_file_outcome(self) -> Optional[FileOutcome]:
        """Map non-clean archive states strictly so incomplete containers never appear CLEAN."""
        if self.corrupt_error or self.member_errors:
            return FileOutcome.ERROR
        if (
            self.encrypted_entries > 0
            or self.unsupported_reason
            or self.limit_exceeded
            or self.partial_scan
        ):
            return FileOutcome.UNSUPPORTED
        return None
