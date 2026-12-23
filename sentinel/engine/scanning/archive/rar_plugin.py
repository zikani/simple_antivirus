"""Bounded RAR4/RAR5 archive plugin with stored extraction and unsupported-stream reporting."""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path

from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    ByteCursor,
    add_limit_evidence,
    add_traversal_evidence,
    is_safe_member_name,
)
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)

_RAR4_MAGIC = b"Rar!\x1a\x07\x00"
_RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"


class RarArchivePlugin(ArchivePlugin):
    """Inspects RAR4 and RAR5 headers, extracts stored payloads, and flags encrypted/compressed entries."""

    plugin_id = "rar"
    format_name = "RAR Archive"
    supported_types = ("rar_archive",)
    priority = 100

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        return file_type == "rar_archive" or header.startswith(b"Rar!\x1a\x07")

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
                magic = fh.read(8)
                if magic.startswith(_RAR5_MAGIC):
                    return self._scan_rar5(fh, file_size, outcome, context)
                if magic.startswith(_RAR4_MAGIC):
                    fh.seek(len(_RAR4_MAGIC))
                    return self._scan_rar4(fh, file_size, outcome, context)
                outcome.corrupt_error = "Unrecognized RAR signature."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
        except (ValueError, struct.error) as exc:
            outcome.corrupt_error = f"Malformed RAR archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        except OSError as exc:
            outcome.corrupt_error = f"RAR I/O error: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome

    def _scan_rar4(
        self, fh, file_size: int, outcome: ArchiveScanOutcome, context: ArchiveScanContext
    ) -> ArchiveScanOutcome:
        budget = context.budget
        saw_end_marker = False
        known_rar4_types = frozenset({0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B})
        while fh.tell() + 7 <= file_size:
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

            block_start = fh.tell()
            base = fh.read(7)
            if len(base) < 7:
                break
            _crc, head_type, head_flags, head_size = struct.unpack("<HBHH", base)
            if head_size < 7 or block_start + head_size > file_size:
                outcome.corrupt_error = "Corrupt RAR4 block header size."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            body = fh.read(head_size - 7)
            add_size = 0
            if head_flags & 0x8000:
                if len(body) < 4:
                    outcome.corrupt_error = "Truncated RAR4 LONG_BLOCK header."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome
                add_size = struct.unpack_from("<I", body, 0)[0]

            if head_type == 0x7B:
                saw_end_marker = True
                break

            if head_type not in known_rar4_types:
                outcome.unsupported_reason = f"Unsupported RAR4 block type {head_type:#x}."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.unsupported_reason)
                return outcome

            if head_type == 0x73 and (head_flags & 0x0080):
                outcome.encrypted_entries += 1
                outcome.partial_scan = True
                outcome.unsupported_reason = "RAR archive headers are encrypted."
                outcome.uninspected_reasons.append("encrypted_rar_headers")
                return outcome

            if head_type == 0x74:
                if len(body) < 25:
                    outcome.corrupt_error = "Truncated RAR4 file header."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome
                pack_low, unp_low, _os, _fcrc, _ftime, _unp_ver, method, name_size, attr = struct.unpack_from(
                    "<IIBIIBBHI", body, 0
                )
                offset = 25
                pack_size = pack_low
                unp_size = unp_low
                if head_flags & 0x0100:
                    if len(body) < offset + 8:
                        outcome.corrupt_error = "Truncated RAR4 64-bit size fields."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    hp, hu = struct.unpack_from("<II", body, offset)
                    pack_size |= hp << 32
                    unp_size |= hu << 32
                    offset += 8

                name_bytes = body[offset : offset + min(name_size, len(body) - offset)]
                if head_flags & 0x0200:
                    name_bytes = name_bytes.split(b"\x00", 1)[0]
                member_name = name_bytes.decode("utf-8", errors="replace")

                is_dir = (head_flags & 0x00E0) == 0x00E0 or bool(attr & 0x10)
                if not is_dir:
                    if head_flags & 0x0004:
                        outcome.encrypted_entries += 1
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.unsupported_reason = "RAR archive contains encrypted entries."
                        outcome.uninspected_reasons.append(f"encrypted_entry:{member_name}")
                        outcome.entry_results.append(
                            EntryResult(member_name, EntryOutcomeStatus.ENCRYPTED, unp_size, plugin_id=self.plugin_id)
                        )
                    elif unp_size > 0 and (unp_size / max(1, pack_size)) > budget.max_compression_ratio:
                        msg = f"RAR compression ratio exceeded ({budget.max_compression_ratio:.0f}:1) on {member_name}."
                        add_limit_evidence(outcome, identifier="archive_compression_ratio", description=msg)
                        return outcome
                    else:
                        reserve_err = budget.reserve_entry(declared_size=unp_size)
                        if reserve_err:
                            ident = "archive_entry_limit" if "entry count" in reserve_err else "archive_size_limit"
                            add_limit_evidence(outcome, identifier=ident, description=reserve_err)
                            return outcome

                        with tempfile.TemporaryDirectory(prefix="sentinel_rar_") as tmp_dir:
                            tmp_root = Path(tmp_dir)
                            if not is_safe_member_name(member_name, tmp_root):
                                add_traversal_evidence(outcome, member_name=member_name, plugin_id=self.plugin_id)
                            elif method == 0x30:
                                if block_start + head_size + pack_size > file_size:
                                    outcome.corrupt_error = "RAR stored entry extends past EOF."
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                                    return outcome
                                payload = fh.read(pack_size)
                                byte_err = budget.consume_bytes(len(payload))
                                if byte_err:
                                    add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                                    return outcome
                                target_file = tmp_root / "payload.bin"
                                target_file.write_bytes(payload)
                                context.inspect_extracted_member(
                                    outcome, member_name, target_file, plugin_id=self.plugin_id
                                )
                            else:
                                outcome.skipped_entries += 1
                                outcome.partial_scan = True
                                outcome.unsupported_reason = (
                                    "Compressed RAR stream uses proprietary format; member payload not decompressed."
                                )
                                outcome.uninspected_reasons.append(f"compressed_rar_entry:{member_name}")
                                outcome.entry_results.append(
                                    EntryResult(
                                        member_name,
                                        EntryOutcomeStatus.UNSUPPORTED,
                                        unp_size,
                                        detail=f"method={method:#x}",
                                        plugin_id=self.plugin_id,
                                    )
                                )

                fh.seek(block_start + head_size + pack_size)
                continue

            fh.seek(block_start + head_size + add_size)

        if not saw_end_marker and not outcome.partial_scan and outcome.corrupt_error is None:
            outcome.corrupt_error = "RAR4 archive is missing its end marker."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome

    def _scan_rar5(
        self, fh, file_size: int, outcome: ArchiveScanOutcome, context: ArchiveScanContext
    ) -> ArchiveScanOutcome:
        budget = context.budget
        saw_end_marker = False
        while fh.tell() + 7 <= file_size:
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

            block_start = fh.tell()
            crc_bytes = fh.read(4)
            if len(crc_bytes) < 4:
                break
            probe = fh.read(min(65536, file_size - fh.tell()))
            p_cur = ByteCursor(probe)
            hdr_size = p_cur.read_vint()
            if hdr_size == 0 or hdr_size > 1024 * 1024:
                outcome.corrupt_error = "Invalid RAR5 header size."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome
            hdr_start_file = block_start + 4 + p_cur.pos
            if hdr_start_file + hdr_size > file_size:
                outcome.corrupt_error = "Truncated RAR5 header block."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            fh.seek(hdr_start_file)
            hdr_bytes = fh.read(hdr_size)
            h_cur = ByteCursor(hdr_bytes)
            h_type = h_cur.read_vint()
            h_flags = h_cur.read_vint()
            extra_sz = h_cur.read_vint() if (h_flags & 0x0001) else 0
            data_sz = h_cur.read_vint() if (h_flags & 0x0002) else 0
            if extra_sz > len(hdr_bytes):
                outcome.corrupt_error = "RAR5 extra area size exceeds header length."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            data_start_file = hdr_start_file + hdr_size
            if h_type == 4:
                outcome.encrypted_entries += 1
                outcome.partial_scan = True
                outcome.unsupported_reason = "RAR5 archive headers are encrypted."
                outcome.uninspected_reasons.append("encrypted_rar5_headers")
                return outcome

            if h_type == 5:
                saw_end_marker = True
                break

            if h_type not in (1, 2, 3):
                outcome.unsupported_reason = f"Unsupported RAR5 header type {h_type}."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.unsupported_reason)
                return outcome

            if h_type == 2:
                file_flags = h_cur.read_vint()
                unp_size = h_cur.read_vint()
                _attrs = h_cur.read_vint()
                if file_flags & 0x0002:
                    h_cur.read_u32()
                if file_flags & 0x0004:
                    h_cur.read_u32()
                comp_info = h_cur.read_vint()
                method = (comp_info >> 7) & 0x07
                _host_os = h_cur.read_vint()
                name_len = h_cur.read_vint()
                member_name = h_cur.read_bytes(min(name_len, h_cur.remaining())).decode(
                    "utf-8", errors="replace"
                )
                # Inspect RAR5 extra area for file encryption record (type 0x01).
                is_encrypted_entry = False
                if extra_sz > 0:
                    e_cur = ByteCursor(hdr_bytes[len(hdr_bytes) - extra_sz :])
                    while e_cur.remaining() > 0:
                        rec_size = e_cur.read_vint()
                        if rec_size == 0 or rec_size > e_cur.remaining():
                            outcome.corrupt_error = "Malformed RAR5 extra record."
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.corrupt_error)
                            return outcome
                        rec_start = e_cur.pos
                        rec_type = e_cur.read_vint()
                        if rec_type == 0x01:
                            is_encrypted_entry = True
                            break
                        consumed = e_cur.pos - rec_start
                        if consumed > rec_size:
                            break
                        e_cur.read_bytes(rec_size - consumed)
                is_dir = bool(file_flags & 0x0001)
                if not is_dir:
                    if is_encrypted_entry:
                        outcome.encrypted_entries += 1
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.unsupported_reason = "RAR5 archive contains encrypted entries."
                        outcome.uninspected_reasons.append(f"encrypted_rar5_entry:{member_name}")
                        outcome.entry_results.append(
                            EntryResult(member_name, EntryOutcomeStatus.ENCRYPTED, unp_size, plugin_id=self.plugin_id)
                        )
                    elif unp_size > 0 and (unp_size / max(1, data_sz)) > budget.max_compression_ratio:
                        msg = f"RAR5 compression ratio exceeded ({budget.max_compression_ratio:.0f}:1) on {member_name}."
                        add_limit_evidence(outcome, identifier="archive_compression_ratio", description=msg)
                        return outcome
                    else:
                        reserve_err = budget.reserve_entry(declared_size=unp_size)
                        if reserve_err:
                            add_limit_evidence(outcome, identifier="archive_limit", description=reserve_err)
                            return outcome

                        with tempfile.TemporaryDirectory(prefix="sentinel_rar5_") as tmp_dir:
                            tmp_root = Path(tmp_dir)
                            if not is_safe_member_name(member_name, tmp_root):
                                add_traversal_evidence(outcome, member_name=member_name, plugin_id=self.plugin_id)
                            elif method == 0:
                                if data_start_file + data_sz > file_size:
                                    outcome.corrupt_error = "RAR5 stored entry extends past EOF."
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                                    return outcome
                                fh.seek(data_start_file)
                                payload = fh.read(data_sz)
                                byte_err = budget.consume_bytes(len(payload))
                                if byte_err:
                                    add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                                    return outcome
                                target_file = tmp_root / "payload.bin"
                                target_file.write_bytes(payload)
                                context.inspect_extracted_member(
                                    outcome, member_name, target_file, plugin_id=self.plugin_id
                                )
                            else:
                                outcome.skipped_entries += 1
                                outcome.partial_scan = True
                                outcome.unsupported_reason = (
                                    "Compressed RAR5 stream uses proprietary format; member payload not decompressed."
                                )
                                outcome.uninspected_reasons.append(f"compressed_rar5_entry:{member_name}")
                                outcome.entry_results.append(
                                    EntryResult(
                                        member_name,
                                        EntryOutcomeStatus.UNSUPPORTED,
                                        unp_size,
                                        detail=f"method={method}",
                                        plugin_id=self.plugin_id,
                                    )
                                )

            fh.seek(data_start_file + data_sz)

        if not saw_end_marker and not outcome.partial_scan and outcome.corrupt_error is None:
            outcome.corrupt_error = "RAR5 archive is missing its end marker."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome
