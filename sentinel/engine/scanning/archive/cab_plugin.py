"""Bounded Microsoft Cabinet (CAB / MSCF) archive plugin with MSZIP and Stored support."""

from __future__ import annotations

import os
import struct
import tempfile
import zlib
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

_CAB_MAGIC = b"MSCF\x00\x00\x00\x00"


class CabArchivePlugin(ArchivePlugin):
    """
    Parses Microsoft CAB headers and folders, decompresses Stored (0) and MSZIP (1)
    folder streams inside ResourceBudget, and reports LZX/Quantum explicitly as UNSUPPORTED.
    """

    plugin_id = "cab"
    format_name = "Microsoft Cabinet (CAB)"
    supported_types = ("cab_archive",)
    priority = 80

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        return file_type == "cab_archive" or header.startswith(_CAB_MAGIC)

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome(plugin_id=self.plugin_id)
        budget = context.budget

        depth_err = budget.check_depth()
        if depth_err:
            add_limit_evidence(outcome, identifier="archive_max_depth", description=depth_err)
            return outcome

        try:
            file_size = os.path.getsize(archive_path)
            if file_size < 36:
                outcome.corrupt_error = "Truncated CAB header (<36 bytes)."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            with open(archive_path, "rb") as fh:
                cfhdr = fh.read(36)
                if cfhdr[:8] != _CAB_MAGIC:
                    outcome.corrupt_error = "Invalid CAB signature."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                _cb_cab, _res2, coff_files, _res3, _ver_min, _ver_maj, c_folders, c_files, flags, _set_id, _i_cab = struct.unpack(
                    "<IIIIBBHHHHH", cfhdr[8:36]
                )

                # Skip optional header extension fields
                cb_cf_header = cb_cf_folder = cb_cf_data = 0
                if flags & 0x0004:  # RESERVE_PRESENT
                    res_hdr = fh.read(4)
                    if len(res_hdr) < 4:
                        outcome.corrupt_error = "Truncated CAB reserve block."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    cb_cf_header, cb_cf_folder, cb_cf_data = struct.unpack("<HBB", res_hdr)
                    fh.seek(cb_cf_header, os.SEEK_CUR)
                if flags & 0x0001:  # PREV_CABINET
                    self._skip_cstr(fh)
                    self._skip_cstr(fh)
                    outcome.unsupported_reason = "Multi-volume CAB archive is incomplete without previous volume."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append("multivolume_cab_prev")
                if flags & 0x0002:  # NEXT_CABINET
                    self._skip_cstr(fh)
                    self._skip_cstr(fh)
                    outcome.unsupported_reason = "Multi-volume CAB archive is incomplete without next volume."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append("multivolume_cab_next")

                if c_folders > 512 or c_files > (budget.max_headers_examined or 5000):
                    msg = f"CAB declares excessive folders ({c_folders}) or files ({c_files})."
                    add_limit_evidence(outcome, identifier="archive_metadata_limit", description=msg)
                    return outcome

                folders: list[tuple[int, int, int]] = []
                for _ in range(c_folders):
                    f_bytes = fh.read(8 + cb_cf_folder)
                    if len(f_bytes) < 8:
                        outcome.corrupt_error = "Truncated CAB CFFOLDER record."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    coff_cab_start, c_cf_data, type_compress = struct.unpack_from("<IHH", f_bytes, 0)
                    folders.append((coff_cab_start, c_cf_data, type_compress & 0x000F))

                if coff_files >= file_size:
                    outcome.corrupt_error = "CAB CFFILE offset beyond EOF."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                fh.seek(coff_files)
                files_by_folder: dict[int, list[tuple[str, int, int]]] = {}
                for _ in range(c_files):
                    hdr_err = budget.consume_header()
                    if hdr_err:
                        add_limit_evidence(outcome, identifier="archive_metadata_limit", description=hdr_err)
                        return outcome
                    f_hdr = fh.read(16)
                    if len(f_hdr) < 16:
                        outcome.corrupt_error = "Truncated CAB CFFILE record."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    cb_file, uoff_folder_start, i_folder, _date, _time, _attribs = struct.unpack("<IIHHHH", f_hdr)
                    name_bytes = self._read_cstr(fh, max_len=1024)
                    member_name = name_bytes.decode("utf-8", errors="replace")
                    files_by_folder.setdefault(i_folder, []).append((member_name, cb_file, uoff_folder_start))

                # Members referencing out-of-range or spanned folder indices cannot be inspected here.
                for folder_idx, members in files_by_folder.items():
                    if folder_idx >= len(folders):
                        for m_name, cb_sz, _uoff in members:
                            outcome.skipped_entries += 1
                            outcome.partial_scan = True
                            outcome.entry_results.append(
                                EntryResult(
                                    m_name,
                                    EntryOutcomeStatus.UNSUPPORTED,
                                    cb_sz,
                                    detail=f"cab_folder_unavailable={folder_idx}",
                                    plugin_id=self.plugin_id,
                                )
                            )
                        outcome.unsupported_reason = (
                            f"CAB member references missing or spanned folder index ({folder_idx})."
                        )
                        outcome.uninspected_reasons.append(f"cab_folder_unavailable:{folder_idx}")

                # Process each folder in turn
                for folder_idx, (coff_start, num_blocks, comp_type) in enumerate(folders):
                    members = files_by_folder.get(folder_idx, [])
                    if not members:
                        continue

                    cancel_err = budget.check_cancelled()
                    if cancel_err:
                        outcome.unsupported_reason = cancel_err
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(cancel_err)
                        return outcome

                    if comp_type not in (0, 1):
                        # LZX (3), Quantum (2), etc. require external/custom decompressor
                        for m_name, cb_sz, _uoff in members:
                            outcome.skipped_entries += 1
                            outcome.partial_scan = True
                            outcome.entry_results.append(
                                EntryResult(
                                    m_name,
                                    EntryOutcomeStatus.UNSUPPORTED,
                                    cb_sz,
                                    detail=f"unsupported_cab_compression={comp_type}",
                                    plugin_id=self.plugin_id,
                                )
                            )
                        outcome.unsupported_reason = f"CAB uses unsupported compression method ({comp_type})."
                        outcome.uninspected_reasons.append(f"unsupported_cab_compression:{comp_type}")
                        continue

                    if coff_start >= file_size:
                        outcome.corrupt_error = "CAB folder data offset beyond EOF."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    fh.seek(coff_start)
                    folder_stream = bytearray()
                    total_comp = 0
                    for _blk in range(num_blocks):
                        d_hdr = fh.read(8 + cb_cf_data)
                        if len(d_hdr) < 8:
                            outcome.corrupt_error = "Truncated CAB CFDATA block."
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.corrupt_error)
                            return outcome
                        _csum, cb_data, cb_uncomp = struct.unpack_from("<IHH", d_hdr, 0)
                        if fh.tell() + cb_data > file_size:
                            outcome.corrupt_error = "CAB CFDATA block extends past EOF."
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.corrupt_error)
                            return outcome
                        block_raw = fh.read(cb_data)
                        total_comp += len(block_raw)

                        if budget.state.get("expanded_bytes", 0) + cb_uncomp > budget.max_expanded_bytes:
                            add_limit_evidence(
                                outcome,
                                identifier="archive_size_limit",
                                description=f"CAB expanded size exceeded budget ({budget.max_expanded_bytes} bytes).",
                            )
                            return outcome
                        if (
                            len(folder_stream) + cb_uncomp > 65536
                            and ((len(folder_stream) + cb_uncomp) / max(1, total_comp)) > budget.max_compression_ratio
                        ):
                            add_limit_evidence(
                                outcome,
                                identifier="archive_compression_ratio",
                                description=f"CAB compression ratio exceeded ({budget.max_compression_ratio:.0f}:1).",
                            )
                            return outcome

                        if comp_type == 0:  # Stored
                            if len(block_raw) < cb_uncomp:
                                outcome.corrupt_error = "Truncated CAB stored CFDATA block."
                                outcome.partial_scan = True
                                outcome.uninspected_reasons.append(outcome.corrupt_error)
                                return outcome
                            decompressed = block_raw[:cb_uncomp]
                        else:  # comp_type == 1 (MSZIP)
                            if not block_raw.startswith(b"CK"):
                                outcome.corrupt_error = "Invalid MSZIP block signature in CAB CFDATA."
                                outcome.partial_scan = True
                                outcome.uninspected_reasons.append(outcome.corrupt_error)
                                return outcome
                            dec = zlib.decompressobj(wbits=-15, zdict=bytes(folder_stream[-32768:]))
                            decompressed = dec.decompress(block_raw[2:], cb_uncomp)
                            if len(decompressed) != cb_uncomp:
                                outcome.corrupt_error = "Truncated or size-mismatched CAB MSZIP block."
                                outcome.partial_scan = True
                                outcome.uninspected_reasons.append(outcome.corrupt_error)
                                return outcome

                        byte_err = budget.consume_bytes(len(decompressed))
                        if byte_err:
                            add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                            return outcome
                        folder_stream.extend(decompressed)

                    for m_name, cb_sz, uoff in members:
                        if uoff + cb_sz > len(folder_stream):
                            outcome.corrupt_error = f"CAB member {m_name} extends past folder stream."
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.corrupt_error)
                            return outcome
                        reserve_err = budget.reserve_entry(declared_size=0)
                        if reserve_err:
                            add_limit_evidence(outcome, identifier="archive_entry_limit", description=reserve_err)
                            return outcome
                        with tempfile.TemporaryDirectory(prefix="sentinel_cab_") as tmp_dir:
                            tmp_root = Path(tmp_dir)
                            if not is_safe_member_name(m_name, tmp_root):
                                add_traversal_evidence(outcome, member_name=m_name, plugin_id=self.plugin_id)
                                continue
                            payload = bytes(folder_stream[uoff : uoff + cb_sz])
                            target_file = tmp_root / "payload.bin"
                            target_file.write_bytes(payload)
                            context.inspect_extracted_member(
                                outcome, m_name, target_file, plugin_id=self.plugin_id
                            )

        except (zlib.error, struct.error, OSError, ValueError) as exc:
            outcome.corrupt_error = f"Malformed CAB archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome

    @staticmethod
    def _read_cstr(fh, *, max_len: int = 1024) -> bytes:
        buf = bytearray()
        while len(buf) < max_len:
            b = fh.read(1)
            if not b or b == b"\x00":
                break
            buf.extend(b)
        return bytes(buf)

    @classmethod
    def _skip_cstr(cls, fh) -> None:
        cls._read_cstr(fh, max_len=1024)
