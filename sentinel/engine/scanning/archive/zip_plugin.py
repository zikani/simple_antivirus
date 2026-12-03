"""Bounded ZIP archive plugin with EOCD preflight, symlink, ratio, and traversal guards."""

from __future__ import annotations

import os
import struct
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import DetectionEvidence, EvidenceStrength
from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    add_limit_evidence,
    add_traversal_evidence,
    is_safe_member_name,
)
from sentinel.engine.scanning.archive.limits import MAX_CENTRAL_DIRECTORY_BYTES
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)

_EOCD_SIG = b"PK\x05\x06"
_EOCD_MAX_TAIL = 65536 + 22


def is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Check POSIX symlink mode stored in upper 16 bits of external_attr."""
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000


def preflight_zip_eocd(
    archive_path: Path,
    *,
    max_entries: int,
    max_headers: int,
) -> Optional[str]:
    """
    Inspect trailing ZIP End-of-Central-Directory (EOCD) BEFORE stdlib zipfile
    allocates Central Directory structures in memory.
    """
    try:
        file_size = os.path.getsize(archive_path)
    except OSError:
        return None
    if file_size < 22:
        return None
    tail_len = min(file_size, _EOCD_MAX_TAIL)
    with open(archive_path, "rb") as handle:
        handle.seek(file_size - tail_len)
        tail = handle.read(tail_len)

    eocd_pos = tail.rfind(_EOCD_SIG)
    if eocd_pos == -1 or eocd_pos + 22 > len(tail):
        return None

    total_entries, cd_size = struct.unpack_from("<HI", tail, eocd_pos + 10)
    if cd_size != 0xFFFFFFFF and cd_size > MAX_CENTRAL_DIRECTORY_BYTES:
        return (
            f"Archive central directory size ({cd_size} bytes) exceeds pre-allocation budget "
            f"({MAX_CENTRAL_DIRECTORY_BYTES} bytes)."
        )
    if total_entries != 0xFFFF and total_entries > max_headers:
        return (
            f"Archive EOCD declares {total_entries} entries, exceeding header pre-allocation limit "
            f"({max_headers}, max_entries={max_entries})."
        )
    return None


class ZipArchivePlugin(ArchivePlugin):
    """Generic PKZIP plugin safely extracting members inside isolated temp directories."""

    plugin_id = "zip"
    format_name = "ZIP Archive"
    supported_types = ("zip_archive",)
    priority = 100

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type == "zip_archive":
            return True
        return header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome(plugin_id=self.plugin_id)
        budget = context.budget

        depth_err = budget.check_depth()
        if depth_err:
            add_limit_evidence(outcome, identifier="archive_max_depth", description=depth_err)
            return outcome

        preflight_err = preflight_zip_eocd(
            archive_path,
            max_entries=budget.max_entries,
            max_headers=int(budget.max_headers_examined or 5000),
        )
        if preflight_err is not None:
            add_limit_evidence(outcome, identifier="archive_metadata_limit", description=preflight_err)
            return outcome

        seen_names: set[str] = set()
        duplicate_reported = False

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    cancel_err = budget.check_cancelled()
                    if cancel_err:
                        outcome.unsupported_reason = cancel_err
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(cancel_err)
                        return outcome

                    timeout_err = budget.check_timeout()
                    if timeout_err:
                        outcome.limit_exceeded = timeout_err
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(timeout_err)
                        return outcome

                    hdr_err = budget.consume_header()
                    if hdr_err:
                        add_limit_evidence(outcome, identifier="archive_metadata_limit", description=hdr_err)
                        return outcome

                    if info.is_dir():
                        continue

                    if info.filename in seen_names and not duplicate_reported:
                        duplicate_reported = True
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_duplicate_member_name",
                                category="archive_anomaly",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description=f"ZIP archive contains duplicate entry name: {info.filename[:256]}",
                            )
                        )
                    seen_names.add(info.filename)

                    if info.file_size < 0 or info.compress_size < 0:
                        outcome.corrupt_error = f"Malformed archive metadata sizes on entry {info.filename!r}."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        outcome.entry_results.append(
                            EntryResult(info.filename, EntryOutcomeStatus.CORRUPT, detail=outcome.corrupt_error, plugin_id=self.plugin_id)
                        )
                        return outcome

                    if is_zip_symlink(info):
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(f"symlink_skipped:{info.filename}")
                        outcome.entry_results.append(
                            EntryResult(info.filename, EntryOutcomeStatus.SKIPPED, detail="symlink", plugin_id=self.plugin_id)
                        )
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
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.unsupported_reason = (
                            "Archive contains encrypted entry that cannot be inspected without password."
                        )
                        outcome.uninspected_reasons.append(f"encrypted_entry:{info.filename}")
                        outcome.entry_results.append(
                            EntryResult(info.filename, EntryOutcomeStatus.ENCRYPTED, info.file_size, plugin_id=self.plugin_id)
                        )
                        continue

                    compressed_size = max(1, info.compress_size)
                    if info.file_size > 0 and (info.file_size / compressed_size) > budget.max_compression_ratio:
                        msg = (
                            f"Suspicious archive compression ratio exceeded ({budget.max_compression_ratio:.0f}:1) "
                            f"on entry {info.filename}"
                        )
                        add_limit_evidence(
                            outcome,
                            identifier="archive_compression_ratio",
                            description=msg,
                            category="archive_anomaly",
                            strength=EvidenceStrength.MODERATE,
                        )
                        return outcome

                    reserve_err = budget.reserve_entry(declared_size=info.file_size)
                    if reserve_err:
                        ident = "archive_entry_limit" if "entry count" in reserve_err else "archive_size_limit"
                        add_limit_evidence(outcome, identifier=ident, description=reserve_err)
                        return outcome

                    with tempfile.TemporaryDirectory(prefix="sentinel_zip_") as tmp_dir:
                        tmp_root = Path(tmp_dir)
                        if not is_safe_member_name(info.filename, tmp_root):
                            add_traversal_evidence(outcome, member_name=info.filename, plugin_id=self.plugin_id)
                            continue

                        target_file = tmp_root / "payload.bin"
                        extracted_bytes = 0
                        with zf.open(info, "r") as src, open(target_file, "wb") as dst:
                            while True:
                                timeout_err = budget.check_timeout()
                                if timeout_err:
                                    outcome.limit_exceeded = timeout_err
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(timeout_err)
                                    return outcome

                                chunk = src.read(65536)
                                if not chunk:
                                    break
                                extracted_bytes += len(chunk)
                                byte_err = budget.consume_bytes(len(chunk))
                                if byte_err:
                                    outcome.limit_exceeded = byte_err
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(byte_err)
                                    return outcome
                                if extracted_bytes > info.file_size:
                                    outcome.corrupt_error = (
                                        f"Archive stream exceeded declared size for {info.filename[:128]} "
                                        f"(declared {info.file_size}, streamed > {extracted_bytes})."
                                    )
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                                    return outcome
                                if (
                                    extracted_bytes > 65536
                                    and (extracted_bytes / compressed_size) > budget.max_compression_ratio
                                ):
                                    msg = (
                                        f"Live archive decompression ratio exceeded ({budget.max_compression_ratio:.0f}:1) "
                                        f"on entry {info.filename[:128]}."
                                    )
                                    outcome.limit_exceeded = msg
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(msg)
                                    return outcome
                                dst.write(chunk)

                        if extracted_bytes != info.file_size:
                            outcome.corrupt_error = (
                                f"Archive member size mismatch for {info.filename[:128]} "
                                f"(declared {info.file_size}, read {extracted_bytes})."
                            )
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.corrupt_error)
                            return outcome

                        context.inspect_extracted_member(
                            outcome, info.filename, target_file, plugin_id=self.plugin_id
                        )

        except zipfile.BadZipFile as exc:
            outcome.corrupt_error = f"Malformed or corrupt ZIP archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        except RuntimeError as exc:
            outcome.unsupported_reason = f"Archive inspection unsupported: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.unsupported_reason)
        except OSError as exc:
            outcome.corrupt_error = f"Archive I/O error: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome
