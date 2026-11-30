"""Bounded, resource-limited ZIP archive scanner with Zip-Slip, symlink, and bomb protection."""

from __future__ import annotations

import os
import posixpath
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Optional

from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
)


MAX_ARCHIVE_HEADERS_EXAMINED = 5000
MAX_MEMBER_NAME_CHARS = 1024


@dataclass
class ArchiveScanOutcome:
    """Aggregated outcome from inspecting a container archive."""

    evidence: list[DetectionEvidence] = field(default_factory=list)
    entries_scanned: int = 0
    encrypted_entries: int = 0
    unsupported_reason: Optional[str] = None
    corrupt_error: Optional[str] = None
    limit_exceeded: Optional[str] = None
    member_errors: list[str] = field(default_factory=list)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Check POSIX symlink file mode stored in upper 16 bits of external_attr."""
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000


def _is_safe_member_name(name: str, extract_root: Path) -> bool:
    """Reject empty/oversized/control-char names, absolute paths, drive prefixes, and Zip-Slip traversal."""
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


class ArchiveScanner:
    """
    Safely inspects ZIP archives inside isolated per-entry temporary directories
    with strict limits against bombs, metadata exhaustion, path traversal, symlinks, and errors.
    """

    def scan_zip(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        *,
        depth: int = 1,
        max_depth: int = 3,
        max_expanded_bytes: int = 64 * 1024 * 1024,
        max_entries: int = 250,
        max_compression_ratio: float = 50.0,
        timeout_seconds: float = 10.0,
        cancellation_token: Optional[CancellationToken] = None,
        started_monotonic: Optional[float] = None,
        budget_state: Optional[dict[str, int]] = None,
    ) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome()
        start_time = started_monotonic if started_monotonic is not None else time.monotonic()
        state = (
            budget_state
            if budget_state is not None
            else {"expanded_bytes": 0, "entries": 0, "headers_examined": 0}
        )
        max_headers = max(MAX_ARCHIVE_HEADERS_EXAMINED, max_entries * 4)

        if depth > max_depth:
            outcome.limit_exceeded = f"Maximum archive nesting depth ({max_depth}) reached."
            outcome.evidence.append(
                DetectionEvidence(
                    engine="archive_scanner",
                    engine_version=ENGINE_VERSION,
                    identifier="archive_max_depth",
                    category="archive_limit",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=outcome.limit_exceeded,
                )
            )
            return outcome

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    if cancellation_token and cancellation_token.is_cancelled:
                        outcome.unsupported_reason = "Cancelled during archive inspection."
                        return outcome

                    if (time.monotonic() - start_time) > timeout_seconds:
                        outcome.limit_exceeded = (
                            f"Archive inspection exceeded {timeout_seconds:.1f}s timeout."
                        )
                        return outcome

                    state["headers_examined"] = state.get("headers_examined", 0) + 1
                    if state["headers_examined"] > max_headers:
                        outcome.limit_exceeded = (
                            f"Archive central directory header budget exceeded ({max_headers})."
                        )
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_metadata_limit",
                                category="archive_limit",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome

                    if info.is_dir():
                        continue

                    state["entries"] += 1
                    if state["entries"] > max_entries:
                        outcome.limit_exceeded = (
                            f"Archive entry count exceeded limit ({max_entries})."
                        )
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_entry_limit",
                                category="archive_limit",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome

                    if info.file_size < 0 or info.compress_size < 0:
                        outcome.corrupt_error = f"Malformed archive metadata sizes on entry {info.filename!r}."
                        return outcome

                    if _is_zip_symlink(info):
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_symlink_entry",
                                category="archive_anomaly",
                                strength=EvidenceStrength.MODERATE,
                                description=f"Archive contains symbolic link entry: {info.filename}",
                            )
                        )
                        continue

                    if info.flag_bits & 0x1:
                        outcome.encrypted_entries += 1
                        outcome.unsupported_reason = (
                            "Archive contains encrypted entry that cannot be inspected without password."
                        )
                        continue

                    compressed_size = max(1, info.compress_size)
                    if info.file_size > 0 and (info.file_size / compressed_size) > max_compression_ratio:
                        outcome.limit_exceeded = (
                            f"Suspicious archive compression ratio exceeded ({max_compression_ratio:.0f}:1) "
                            f"on entry {info.filename}"
                        )
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_compression_ratio",
                                category="archive_anomaly",
                                strength=EvidenceStrength.MODERATE,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome

                    if state["expanded_bytes"] + info.file_size > max_expanded_bytes:
                        outcome.limit_exceeded = (
                            f"Archive expanded size exceeded limit ({max_expanded_bytes} bytes)."
                        )
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_size_limit",
                                category="archive_limit",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome

                    with tempfile.TemporaryDirectory(prefix="sentinel_arc_") as tmp_dir:
                        tmp_root = Path(tmp_dir)
                        if not _is_safe_member_name(info.filename, tmp_root):
                            outcome.evidence.append(
                                DetectionEvidence(
                                    engine="archive_scanner",
                                    engine_version=ENGINE_VERSION,
                                    identifier="archive_path_traversal",
                                    category="archive_security",
                                    strength=EvidenceStrength.MODERATE,
                                    description=f"Archive Zip-Slip path traversal rejected: {info.filename[:256]}",
                                )
                            )
                            continue

                        target_file = tmp_root / "payload.bin"
                        extracted_bytes = 0
                        with zf.open(info, "r") as src, open(target_file, "wb") as dst:
                            while True:
                                if (time.monotonic() - start_time) > timeout_seconds:
                                    outcome.limit_exceeded = (
                                        f"Archive extraction exceeded {timeout_seconds:.1f}s timeout."
                                    )
                                    return outcome
                                chunk = src.read(65536)
                                if not chunk:
                                    break
                                extracted_bytes += len(chunk)
                                state["expanded_bytes"] += len(chunk)
                                if state["expanded_bytes"] > max_expanded_bytes:
                                    outcome.limit_exceeded = (
                                        f"Archive expanded bytes exceeded limit ({max_expanded_bytes})."
                                    )
                                    return outcome
                                dst.write(chunk)

                        if extracted_bytes != info.file_size:
                            outcome.corrupt_error = (
                                f"Archive member size mismatch for {info.filename[:128]} "
                                f"(declared {info.file_size}, read {extracted_bytes})."
                            )
                            return outcome

                        outcome.entries_scanned += 1
                        inspect_res = inspect_file_fn(target_file)
                        if isinstance(inspect_res, tuple) and len(inspect_res) == 2:
                            entry_ev, m_errors = inspect_res
                            outcome.member_errors.extend(m_errors)
                        else:
                            entry_ev = inspect_res  # type: ignore[assignment]

                        for ev in entry_ev:
                            outcome.evidence.append(
                                DetectionEvidence(
                                    engine=ev.engine,
                                    engine_version=ev.engine_version,
                                    identifier=ev.identifier,
                                    category=ev.category,
                                    strength=ev.strength,
                                    description=f"[archive:{info.filename}] {ev.description}",
                                    file_hash=ev.file_hash,
                                    source=ev.source,
                                    definition_version=ev.definition_version,
                                    metadata={**ev.metadata, "archive_member": info.filename},
                                )
                            )

                        # Recurse safely if nested entry is itself a ZIP archive
                        if target_file.exists():
                            with open(target_file, "rb") as hdr_f:
                                hdr = hdr_f.read(4)
                            if hdr in (b"PK\x03\x04", b"PK\x05\x06"):
                                nested = self.scan_zip(
                                    target_file,
                                    inspect_file_fn,
                                    depth=depth + 1,
                                    max_depth=max_depth,
                                    max_expanded_bytes=max_expanded_bytes,
                                    max_entries=max_entries,
                                    max_compression_ratio=max_compression_ratio,
                                    timeout_seconds=timeout_seconds,
                                    cancellation_token=cancellation_token,
                                    started_monotonic=start_time,
                                    budget_state=state,
                                )
                                outcome.evidence.extend(nested.evidence)
                                outcome.entries_scanned += nested.entries_scanned
                                outcome.encrypted_entries += nested.encrypted_entries
                                outcome.member_errors.extend(nested.member_errors)
                                if nested.corrupt_error and not outcome.corrupt_error:
                                    outcome.corrupt_error = nested.corrupt_error
                                if nested.limit_exceeded and not outcome.limit_exceeded:
                                    outcome.limit_exceeded = nested.limit_exceeded
                                if nested.unsupported_reason and not outcome.unsupported_reason:
                                    outcome.unsupported_reason = nested.unsupported_reason

        except zipfile.BadZipFile as exc:
            outcome.corrupt_error = f"Malformed or corrupt ZIP archive: {exc}"
        except RuntimeError as exc:
            # e.g. encrypted or unsupported compression method in stdlib zipfile
            outcome.unsupported_reason = f"Archive inspection unsupported: {exc}"
        except OSError as exc:
            outcome.corrupt_error = f"Archive I/O error: {exc}"

        return outcome

    @staticmethod
    def map_non_clean_outcome(outcome: ArchiveScanOutcome) -> Optional[FileOutcome]:
        if outcome.corrupt_error or outcome.member_errors:
            return FileOutcome.ERROR
        if outcome.encrypted_entries > 0 or outcome.unsupported_reason or outcome.limit_exceeded:
            return FileOutcome.UNSUPPORTED
        return None
