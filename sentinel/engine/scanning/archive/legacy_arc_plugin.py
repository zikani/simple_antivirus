"""Bounded legacy archive format plugin (ARJ, LZH/LHA, ALZ, EGG, ACE)."""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path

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

_ARJ_MAGIC = b"\x60\xea"
_ALZ_MAGIC = b"ALZ\x01"
_EGG_MAGIC = b"EGGA"
_ACE_MAGIC = b"**ACE**"


class LegacyArchivePlugin(ArchivePlugin):
    """
    Bounds-checked parser for legacy Korean/DOS archive formats popularized by KicomAV:
    ARJ (stored member extraction + compressed fail-closed), LZH (`-lh0-`..`-lh7-`),
    ALZ (`ALZ\\x01`), EGG (`EGGA`), and ACE (`**ACE**`).
    """

    plugin_id = "legacy_arc"
    format_name = "Legacy Archive (ARJ/LZH/ALZ/EGG/ACE)"
    supported_types = (
        "arj_archive",
        "lzh_archive",
        "alz_archive",
        "egg_archive",
        "ace_archive",
    )
    priority = 85

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type in self.supported_types:
            return True
        if header.startswith(_ARJ_MAGIC) or header.startswith(_ALZ_MAGIC) or header.startswith(_EGG_MAGIC):
            return True
        if len(header) >= 14 and header[7:14] == _ACE_MAGIC:
            return True
        if len(header) >= 7 and header[2:5] in (b"-lh", b"-lz") and header[6:7] == b"-":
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
            file_size = os.path.getsize(archive_path)
            with open(archive_path, "rb") as fh:
                hdr = fh.read(min(file_size, 32))

            if hdr.startswith(_ARJ_MAGIC):
                return self._scan_arj(archive_path, context, outcome)
            if len(hdr) >= 7 and hdr[2:5] in (b"-lh", b"-lz") and hdr[6:7] == b"-":
                return self._scan_lzh(archive_path, context, outcome)

            fmt_label = "ALZ" if hdr.startswith(_ALZ_MAGIC) else ("EGG" if hdr.startswith(_EGG_MAGIC) else "ACE")
            outcome.unsupported_reason = (
                f"Legacy {fmt_label} compression stream requires external codec; contents not expanded."
            )
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.unsupported_reason)
            outcome.entry_results.append(
                EntryResult(
                    name=f"{fmt_label}_stream",
                    status=EntryOutcomeStatus.UNSUPPORTED,
                    size_bytes=file_size,
                    detail=outcome.unsupported_reason,
                    plugin_id=self.plugin_id,
                )
            )
            return outcome
        except Exception as exc:
            outcome.corrupt_error = f"Legacy archive parse failure: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
            return outcome

    def _scan_arj(
        self,
        archive_path: Path,
        context: ArchiveScanContext,
        outcome: ArchiveScanOutcome,
    ) -> ArchiveScanOutcome:
        budget = context.budget
        file_size = os.path.getsize(archive_path)
        with tempfile.TemporaryDirectory(prefix="sentinel_arj_") as tmpdir:
            tmp_root = Path(tmpdir)
            with open(archive_path, "rb") as fh:
                pos = 0
                is_first = True
                saw_end_marker = False
                while pos < file_size:
                    fh.seek(pos)
                    sig_len = fh.read(4)
                    if len(sig_len) < 4:
                        outcome.corrupt_error = "Truncated ARJ block signature; archive end is unverified."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    if sig_len[:2] != _ARJ_MAGIC:
                        outcome.corrupt_error = f"Invalid ARJ block signature at offset {pos}."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    basic_size = struct.unpack_from("<H", sig_len, 2)[0]
                    if basic_size == 0:
                        saw_end_marker = True
                        break  # End of ARJ archive
                    if basic_size > 4096 or pos + 4 + basic_size + 6 > file_size:
                        outcome.corrupt_error = "Malformed or truncated ARJ header."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    hdr_err = budget.consume_header()
                    if hdr_err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=hdr_err)
                        return outcome

                    basic = fh.read(basic_size)
                    _crc_ext = fh.read(6)  # 4B CRC32 + 2B ext header size
                    ext_size = struct.unpack_from("<H", _crc_ext, 4)[0]
                    data_pos = pos + 4 + basic_size + 6 + (ext_size + 4 if ext_size else 0)
                    if data_pos > file_size:
                        outcome.corrupt_error = "ARJ extended header extends beyond EOF."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    if is_first:
                        is_first = False
                        pos = data_pos
                        continue

                    if len(basic) < 30:
                        outcome.corrupt_error = "Short ARJ local file header."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    first_hdr_sz = basic[0]
                    if first_hdr_sz < 30 or first_hdr_sz > len(basic):
                        outcome.corrupt_error = "Invalid ARJ local header size."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    arj_flags = basic[4]
                    method = basic[5]
                    comp_size, orig_size = struct.unpack_from("<II", basic, 12)
                    name_slice = basic[first_hdr_sz:]
                    member_name = name_slice.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

                    if data_pos + comp_size > file_size:
                        outcome.corrupt_error = f"Truncated ARJ member data: {member_name}"
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    if arj_flags & 0x01:
                        outcome.encrypted_entries += 1
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(f"encrypted_entry:{member_name}")
                        outcome.entry_results.append(
                            EntryResult(
                                name=member_name,
                                status=EntryOutcomeStatus.ENCRYPTED,
                                size_bytes=orig_size,
                                detail="Encrypted ARJ entry",
                                plugin_id=self.plugin_id,
                            )
                        )
                        pos = data_pos + comp_size
                        continue

                    if not is_safe_member_name(member_name, tmp_root):
                        add_traversal_evidence(outcome, member_name=member_name, plugin_id=self.plugin_id)
                        pos = data_pos + comp_size
                        continue

                    if method == 0:
                        lim_err = budget.consume_entry(comp_size)
                        if lim_err:
                            add_limit_evidence(outcome, identifier="archive_limit", description=lim_err)
                            return outcome
                        fh.seek(data_pos)
                        dest = tmp_root / Path(member_name).name
                        dest.write_bytes(fh.read(comp_size))
                        context.inspect_extracted_member(outcome, member_name, dest, plugin_id=self.plugin_id)
                    else:
                        outcome.unsupported_reason = f"ARJ compression method {method} requires external decoder."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.unsupported_reason)
                        outcome.entry_results.append(
                            EntryResult(
                                name=member_name,
                                status=EntryOutcomeStatus.UNSUPPORTED,
                                size_bytes=orig_size,
                                detail=outcome.unsupported_reason,
                                plugin_id=self.plugin_id,
                            )
                        )
                    pos = data_pos + comp_size
                if not saw_end_marker and not outcome.partial_scan and outcome.corrupt_error is None:
                    outcome.corrupt_error = "ARJ archive is missing its end marker."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome

    def _scan_lzh(
        self,
        archive_path: Path,
        context: ArchiveScanContext,
        outcome: ArchiveScanOutcome,
    ) -> ArchiveScanOutcome:
        budget = context.budget
        file_size = os.path.getsize(archive_path)
        with tempfile.TemporaryDirectory(prefix="sentinel_lzh_") as tmpdir:
            tmp_root = Path(tmpdir)
            with open(archive_path, "rb") as fh:
                pos = 0
                saw_end_marker = False
                while pos < file_size:
                    fh.seek(pos)
                    first = fh.read(1)
                    if first == b"\x00":
                        saw_end_marker = True
                        break
                    if len(first) != 1 or file_size - pos < 21:
                        outcome.corrupt_error = "Truncated LZH header; archive end is unverified."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    fh.seek(pos)
                    prefix = fh.read(21)
                    if len(prefix) != 21:
                        outcome.corrupt_error = "Truncated LZH header; archive end is unverified."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    hdr_sz = prefix[0]
                    if hdr_sz + 2 < 21:
                        outcome.corrupt_error = "Invalid LZH header size."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    method = prefix[2:7].decode("ascii", errors="replace")
                    comp_size, orig_size = struct.unpack_from("<II", prefix, 7)
                    hdr_err = budget.consume_header()
                    if hdr_err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=hdr_err)
                        return outcome

                    level = prefix[20]
                    if level > 2:
                        outcome.unsupported_reason = f"LZH header level {level} unsupported."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.unsupported_reason)
                        return outcome

                    fh.seek(pos + 21)
                    rest_len = max(0, hdr_sz + 2 - 21)
                    rest = fh.read(min(rest_len, 512))
                    name_len = rest[0] if rest else 0
                    member_name = (
                        rest[1 : 1 + name_len].decode("utf-8", errors="replace")
                        if name_len and len(rest) >= 1 + name_len
                        else f"lzh_entry_{pos}"
                    )
                    data_pos = pos + hdr_sz + 2
                    if data_pos + comp_size > file_size:
                        outcome.corrupt_error = f"Truncated LZH member: {member_name}"
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    if not is_safe_member_name(member_name, tmp_root):
                        add_traversal_evidence(outcome, member_name=member_name, plugin_id=self.plugin_id)
                        pos = data_pos + comp_size
                        continue

                    if method == "-lh0-":
                        lim_err = budget.consume_entry(comp_size)
                        if lim_err:
                            add_limit_evidence(outcome, identifier="archive_limit", description=lim_err)
                            return outcome
                        fh.seek(data_pos)
                        dest = tmp_root / Path(member_name).name
                        dest.write_bytes(fh.read(comp_size))
                        context.inspect_extracted_member(outcome, member_name, dest, plugin_id=self.plugin_id)
                    else:
                        outcome.unsupported_reason = f"LZH method {method} requires external decoder."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.unsupported_reason)
                        outcome.entry_results.append(
                            EntryResult(
                                name=member_name,
                                status=EntryOutcomeStatus.UNSUPPORTED,
                                size_bytes=orig_size,
                                detail=outcome.unsupported_reason,
                                plugin_id=self.plugin_id,
                            )
                        )
                    pos = data_pos + comp_size
                if not saw_end_marker and not outcome.partial_scan and outcome.corrupt_error is None:
                    outcome.corrupt_error = "LZH archive is missing its end marker."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome
