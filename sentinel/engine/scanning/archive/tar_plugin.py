"""Bounded TAR, GZIP, XZ, and BZIP2 archive/stream plugin."""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import tarfile
import tempfile
import zlib
from pathlib import Path
from typing import Callable

from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import DetectionEvidence, EvidenceStrength
from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    add_limit_evidence,
    add_traversal_evidence,
    is_safe_member_name,
)
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)

_GZIP_MAGIC = b"\x1f\x8b"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_BZ2_MAGIC = b"BZh"


def _is_tar_header(header: bytes) -> bool:
    return len(header) >= 265 and header[257:262] == b"ustar"


class TarCompressedPlugin(ArchivePlugin):
    """Handles TAR archives and GZIP/XZ/BZIP2 compressed streams safely under shared budget."""

    plugin_id = "tar_stream"
    format_name = "TAR / GZIP / XZ / BZIP2 Container"
    supported_types = ("tar_archive", "gzip_archive", "xz_archive", "bzip2_archive")
    priority = 95

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type in self.supported_types:
            return True
        if header.startswith((_GZIP_MAGIC, _XZ_MAGIC, _BZ2_MAGIC)) or _is_tar_header(header):
            return True
        if path.suffix.lower() in (".tar", ".tgz", ".tbz2", ".txz", ".gz", ".xz", ".bz2"):
            return True
        return False

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome(plugin_id=self.plugin_id)
        budget = context.budget

        depth_err = budget.check_depth()
        if depth_err:
            add_limit_evidence(outcome, identifier="archive_max_depth", description=depth_err)
            return outcome

        try:
            with open(archive_path, "rb") as fh:
                hdr = fh.read(512)
        except OSError as exc:
            outcome.corrupt_error = f"Container read error: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
            return outcome

        if _is_tar_header(hdr) or archive_path.suffix.lower() == ".tar":
            return self._scan_tar(archive_path, outcome, context)

        opener: Callable[[Path], object] | None = None
        stream_label = "compressed_stream.bin"
        if hdr.startswith(_GZIP_MAGIC):
            opener = lambda p: gzip.GzipFile(filename=p, mode="rb")
            stream_label = archive_path.stem or "gzip_payload.bin"
        elif hdr.startswith(_XZ_MAGIC):
            opener = lambda p: lzma.LZMAFile(filename=p, mode="rb")
            stream_label = archive_path.stem or "xz_payload.bin"
        elif hdr.startswith(_BZ2_MAGIC):
            opener = lambda p: bz2.BZ2File(filename=p, mode="rb")
            stream_label = archive_path.stem or "bz2_payload.bin"

        if opener is None:
            outcome.corrupt_error = "Malformed or unrecognized TAR/compressed stream header."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
            return outcome

        return self._scan_compressed_stream(archive_path, opener, stream_label, outcome, context)

    def _scan_compressed_stream(
        self,
        archive_path: Path,
        opener: Callable[[Path], object],
        member_name: str,
        outcome: ArchiveScanOutcome,
        context: ArchiveScanContext,
    ) -> ArchiveScanOutcome:
        budget = context.budget
        compressed_size = max(1, os.path.getsize(archive_path))
        reserve_err = budget.reserve_entry(declared_size=0)
        if reserve_err:
            add_limit_evidence(outcome, identifier="archive_entry_limit", description=reserve_err)
            return outcome

        with tempfile.TemporaryDirectory(prefix="sentinel_stream_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            target_file = tmp_root / "payload.bin"
            extracted_bytes = 0
            try:
                src = opener(archive_path)
                with src, open(target_file, "wb") as dst:  # type: ignore[attr-defined]
                    while True:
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

                        chunk = src.read(65536)  # type: ignore[attr-defined]
                        if not chunk:
                            break
                        extracted_bytes += len(chunk)
                        byte_err = budget.consume_bytes(len(chunk))
                        if byte_err:
                            add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                            return outcome
                        if (
                            extracted_bytes > 65536
                            and (extracted_bytes / compressed_size) > budget.max_compression_ratio
                        ):
                            msg = (
                                "Compressed stream decompression ratio exceeded "
                                f"({budget.max_compression_ratio:.0f}:1) on {member_name[:128]}."
                            )
                            add_limit_evidence(
                                outcome,
                                identifier="archive_compression_ratio",
                                description=msg,
                                category="archive_anomaly",
                                strength=EvidenceStrength.MODERATE,
                            )
                            return outcome
                        dst.write(chunk)
            except (EOFError, OSError, lzma.LZMAError, zlib.error, ValueError) as exc:
                outcome.corrupt_error = f"Corrupt compressed stream: {exc}"
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            # Inspect decompressed stream and recurse if TAR or another nested container
            if target_file.exists():
                hdr = target_file.read_bytes()[:512] if target_file.stat().st_size <= 512 else b""
                if not hdr:
                    with open(target_file, "rb") as tf:
                        hdr = tf.read(512)
                if _is_tar_header(hdr):
                    nested_tar = self._scan_tar(target_file, ArchiveScanOutcome(plugin_id="tar"), ArchiveScanContext(
                        inspect_file_fn=context.inspect_file_fn,
                        scan_nested_fn=context.scan_nested_fn,
                        budget=budget.child(),
                    ))
                    outcome.merge(nested_tar)
                else:
                    context.inspect_extracted_member(
                        outcome, member_name, target_file, plugin_id=self.plugin_id
                    )
        return outcome

    def _scan_tar(
        self,
        tar_path: Path,
        outcome: ArchiveScanOutcome,
        context: ArchiveScanContext,
    ) -> ArchiveScanOutcome:
        budget = context.budget
        try:
            with tarfile.open(tar_path, mode="r:") as tf:
                for member in tf:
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

                    if member.isdir():
                        continue

                    if member.issym() or member.islnk():
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(f"tar_link_skipped:{member.name}")
                        outcome.entry_results.append(
                            EntryResult(member.name, EntryOutcomeStatus.SKIPPED, detail="symlink_or_hardlink", plugin_id=self.plugin_id)
                        )
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_symlink_entry",
                                category="archive_anomaly",
                                strength=EvidenceStrength.MODERATE,
                                description=f"TAR contains link entry: {member.name}",
                            )
                        )
                        continue

                    if not member.isreg():
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(f"tar_special_node_skipped:{member.name}")
                        continue

                    reserve_err = budget.reserve_entry(declared_size=max(0, member.size))
                    if reserve_err:
                        ident = "archive_entry_limit" if "entry count" in reserve_err else "archive_size_limit"
                        add_limit_evidence(outcome, identifier=ident, description=reserve_err)
                        return outcome

                    with tempfile.TemporaryDirectory(prefix="sentinel_tar_") as tmp_dir:
                        tmp_root = Path(tmp_dir)
                        if not is_safe_member_name(member.name, tmp_root):
                            add_traversal_evidence(outcome, member_name=member.name, plugin_id=self.plugin_id)
                            continue

                        src = tf.extractfile(member)
                        if src is None:
                            outcome.skipped_entries += 1
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(f"tar_unreadable_entry:{member.name}")
                            continue

                        target_file = tmp_root / "payload.bin"
                        extracted = 0
                        with src, open(target_file, "wb") as dst:
                            while True:
                                chunk = src.read(65536)
                                if not chunk:
                                    break
                                extracted += len(chunk)
                                byte_err = budget.consume_bytes(len(chunk))
                                if byte_err:
                                    add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                                    return outcome
                                if extracted > member.size:
                                    outcome.corrupt_error = f"TAR member {member.name} exceeded declared size."
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                                    return outcome
                                dst.write(chunk)
                        if extracted != member.size:
                            outcome.corrupt_error = f"TAR member {member.name} is truncated."
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.corrupt_error)
                            return outcome

                        context.inspect_extracted_member(
                            outcome, member.name, target_file, plugin_id=self.plugin_id
                        )
        except (tarfile.TarError, EOFError, OSError) as exc:
            outcome.corrupt_error = f"Malformed or corrupt TAR archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome
