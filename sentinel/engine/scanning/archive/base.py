"""Abstract plugin interface, path safety guards, and shared context helpers."""

from __future__ import annotations

import posixpath
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable, Optional

from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import DetectionEvidence, EvidenceStrength
from sentinel.engine.scanning.archive.limits import MAX_MEMBER_NAME_CHARS, ResourceBudget
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)


def is_safe_member_name(name: str, extract_root: Path) -> bool:
    """Reject empty, oversized, control-char, absolute, drive-prefixed, or traversal paths."""
    if not name or len(name) > MAX_MEMBER_NAME_CHARS or any(ord(ch) < 32 for ch in name):
        return False
    normalized_slashes = name.replace("\\", "/")
    if normalized_slashes.startswith("/") or ":" in normalized_slashes.split("/")[0]:
        return False
    pure = PurePosixPath(posixpath.normpath(normalized_slashes))
    if pure.is_absolute() or ".." in pure.parts:
        return False
    dest = (extract_root / Path(*pure.parts)).resolve(strict=False)
    root_resolved = extract_root.resolve(strict=False)
    try:
        dest.relative_to(root_resolved)
        return True
    except ValueError:
        return False


class ByteCursor:
    """Bounds-checked binary cursor for parsing untrusted archive headers."""

    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data)

    def remaining(self) -> int:
        return max(0, self.end - self.pos)

    def read_byte(self) -> int:
        if self.pos >= self.end:
            raise ValueError("Unexpected EOF while reading archive byte.")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_bytes(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self.end:
            raise ValueError(f"Unexpected EOF requesting {count} bytes from archive header.")
        out = self.data[self.pos : self.pos + count]
        self.pos += count
        return out

    def read_u16(self) -> int:
        return struct.unpack("<H", self.read_bytes(2))[0]

    def read_u32(self) -> int:
        return struct.unpack("<I", self.read_bytes(4))[0]

    def read_u64(self) -> int:
        return struct.unpack("<Q", self.read_bytes(8))[0]

    def read_7z_uint64(self) -> int:
        first = self.read_byte()
        mask = 0x80
        value = 0
        for i in range(8):
            if (first & mask) == 0:
                high = first & (mask - 1)
                return value | (high << (8 * i))
            value |= self.read_byte() << (8 * i)
            mask >>= 1
        return value

    def read_vint(self) -> int:
        result = 0
        shift = 0
        for _ in range(10):
            b = self.read_byte()
            result |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return result
            shift += 7
        raise ValueError("Oversized RAR5 vint field.")


def add_limit_evidence(
    outcome: ArchiveScanOutcome,
    *,
    identifier: str,
    description: str,
    category: str = "archive_limit",
    strength: EvidenceStrength = EvidenceStrength.WEAK_CONTEXT,
) -> None:
    outcome.limit_exceeded = description
    outcome.partial_scan = True
    outcome.uninspected_reasons.append(description)
    outcome.evidence.append(
        DetectionEvidence(
            engine="archive_scanner",
            engine_version=ENGINE_VERSION,
            identifier=identifier,
            category=category,
            strength=strength,
            description=description,
        )
    )


def add_traversal_evidence(
    outcome: ArchiveScanOutcome,
    *,
    member_name: str,
    plugin_id: str,
) -> None:
    outcome.skipped_entries += 1
    outcome.partial_scan = True
    outcome.uninspected_reasons.append(f"path_traversal_rejected:{member_name[:128]}")
    outcome.entry_results.append(
        EntryResult(
            name=member_name[:256],
            status=EntryOutcomeStatus.SKIPPED,
            detail="path_traversal_rejected",
            plugin_id=plugin_id,
        )
    )
    outcome.evidence.append(
        DetectionEvidence(
            engine="archive_scanner",
            engine_version=ENGINE_VERSION,
            identifier="archive_path_traversal",
            category="archive_security",
            strength=EvidenceStrength.MODERATE,
            description=f"Archive path traversal rejected: {member_name[:256]}",
        )
    )


@dataclass
class ArchiveScanContext:
    """Execution context handed to an ArchivePlugin during container inspection."""

    inspect_file_fn: Callable[[Path], object]
    scan_nested_fn: Callable[[Path, ResourceBudget], Optional[ArchiveScanOutcome]]
    budget: ResourceBudget

    def inspect_extracted_member(
        self,
        outcome: ArchiveScanOutcome,
        member_name: str,
        target_file: Path,
        *,
        plugin_id: str,
        extra_metadata: Optional[dict[str, object]] = None,
    ) -> None:
        outcome.entries_scanned += 1
        size_bytes = target_file.stat().st_size if target_file.exists() else 0
        inspect_res = self.inspect_file_fn(target_file)
        if isinstance(inspect_res, tuple) and len(inspect_res) == 2:
            entry_ev, m_errors = inspect_res
            outcome.member_errors.extend(m_errors)
        else:
            entry_ev = inspect_res  # type: ignore[assignment]
            m_errors = []

        ev_list = list(entry_ev or [])
        base_meta = {"archive_member": member_name, "archive_plugin": plugin_id}
        if extra_metadata:
            base_meta.update(extra_metadata)

        for ev in ev_list:
            outcome.evidence.append(
                DetectionEvidence(
                    engine=ev.engine,
                    engine_version=ev.engine_version,
                    identifier=ev.identifier,
                    category=ev.category,
                    strength=ev.strength,
                    description=f"[archive:{member_name}] {ev.description}",
                    file_hash=ev.file_hash,
                    source=ev.source,
                    definition_version=ev.definition_version,
                    metadata={**ev.metadata, **base_meta},
                    detector_id=ev.detector_id,
                    detector_version=ev.detector_version,
                    detector_trust=ev.detector_trust,
                    confidence=ev.confidence,
                    validation_tier=ev.validation_tier,
                    definition_id=ev.definition_id,
                    reference=ev.reference,
                )
            )

        status = (
            EntryOutcomeStatus.ERROR
            if m_errors
            else (EntryOutcomeStatus.DETECTED if ev_list else EntryOutcomeStatus.SCANNED)
        )
        outcome.entry_results.append(
            EntryResult(
                name=member_name,
                status=status,
                size_bytes=size_bytes,
                plugin_id=plugin_id,
            )
        )

        if target_file.exists():
            nested = self.scan_nested_fn(target_file, self.budget.child())
            if nested is not None:
                outcome.merge(nested)


class ArchivePlugin(ABC):
    """Contract implemented by format-specific archive/container inspection plugins."""

    plugin_id: str = "base"
    format_name: str = "Base Archive"
    supported_types: tuple[str, ...] = ()
    priority: int = 100

    @abstractmethod
    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        """Return True if this plugin handles the file content/container."""

    @abstractmethod
    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        """Inspect container entries strictly within context.budget."""
