"""OOXML and OLE2 Compound Document container plugin extracting embedded payloads safely."""

from __future__ import annotations

import os
import struct
import tempfile
import zipfile
from pathlib import Path

from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    add_limit_evidence,
    is_safe_member_name,
)
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)
from sentinel.engine.scanning.archive.zip_plugin import ZipArchivePlugin

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_END_OF_CHAIN = 0xFFFFFFFE
_FREE_SECT = 0xFFFFFFFF


class OfficeContainerPlugin(ArchivePlugin):
    """
    Handles OOXML packages (`Word`/`Excel`/`PowerPoint` ZIPs with `[Content_Types].xml`)
    and OLE2 Compound Documents (`\\xD0\\xCF\\x11\\xE0...`), extracting embedded macros,
    OLE objects, and native stream attachments within shared resource budgets.
    """

    plugin_id = "office_container"
    format_name = "Office OOXML / OLE2 Container"
    supported_types = ("zip_archive", "ole_compound", "ooxml_container")
    priority = 50

    def __init__(self) -> None:
        self._zip = ZipArchivePlugin()

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type in ("ole_compound", "ooxml_container"):
            return True
        if header.startswith(_OLE_MAGIC):
            return True
        if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    names = zf.namelist()[:64]
                    return "[Content_Types].xml" in names or any(
                        n.startswith(("word/", "xl/", "ppt/")) for n in names
                    )
            except (OSError, zipfile.BadZipFile):
                return path.suffix.lower() in (".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm")
        return False

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        try:
            with open(archive_path, "rb") as fh:
                hdr = fh.read(16)
        except OSError as exc:
            out = ArchiveScanOutcome(plugin_id=self.plugin_id, corrupt_error=str(exc), partial_scan=True)
            out.uninspected_reasons.append(out.corrupt_error)
            return out

        if hdr.startswith(_OLE_MAGIC):
            return self._scan_ole2(archive_path, context)

        outcome = self._zip.scan(archive_path, context)
        outcome.plugin_id = self.plugin_id
        for entry in outcome.entry_results:
            low = entry.name.lower()
            if "vbaproject.bin" in low or "/embeddings/" in low:
                # Already extracted and passed to all detectors & nested archive scanners
                pass
        return outcome

    def _scan_ole2(self, ole_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome(plugin_id=self.plugin_id)
        budget = context.budget

        depth_err = budget.check_depth()
        if depth_err:
            add_limit_evidence(outcome, identifier="archive_max_depth", description=depth_err)
            return outcome

        try:
            file_size = os.path.getsize(ole_path)
            if file_size < 512:
                outcome.corrupt_error = "Truncated OLE2 compound document (<512 bytes)."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            with open(ole_path, "rb") as fh:
                hdr = fh.read(512)
                if not hdr.startswith(_OLE_MAGIC):
                    outcome.corrupt_error = "Invalid OLE2 header magic."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                sector_shift = struct.unpack_from("<H", hdr, 30)[0]
                if sector_shift not in (9, 12):  # 512 or 4096 bytes
                    outcome.corrupt_error = f"Unsupported/invalid OLE2 sector shift {sector_shift}."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome
                sector_size = 1 << sector_shift
                num_fat_sectors = struct.unpack_from("<I", hdr, 44)[0]
                first_dir_sect = struct.unpack_from("<I", hdr, 48)[0]
                mini_cutoff = struct.unpack_from("<I", hdr, 56)[0]
                difat_entries = [x for x in struct.unpack_from("<109I", hdr, 76) if x != _FREE_SECT]

                # Build bounded FAT table (cap FAT reads strictly at 16 MB)
                fat: list[int] = []
                max_fat_sectors = min(num_fat_sectors, 4096, len(difat_entries))
                for f_sec in difat_entries[:max_fat_sectors]:
                    off = (f_sec + 1) * sector_size
                    if off + sector_size > file_size:
                        outcome.corrupt_error = "OLE2 FAT sector extends beyond EOF."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    fh.seek(off)
                    sec_data = fh.read(sector_size)
                    fat.extend(struct.unpack(f"<{sector_size // 4}I", sec_data))

                def read_chain(start_sect: int, max_bytes: int) -> bytes:
                    out = bytearray()
                    seen_s: set[int] = set()
                    cur = start_sect
                    while cur not in (_END_OF_CHAIN, _FREE_SECT) and cur < len(fat):
                        if cur in seen_s:
                            raise ValueError("Cyclic OLE2 sector chain detected.")
                        seen_s.add(cur)
                        off = (cur + 1) * sector_size
                        if off + sector_size > file_size:
                            raise ValueError("OLE2 sector pointer past EOF.")
                        fh.seek(off)
                        chunk = fh.read(sector_size)
                        out.extend(chunk)
                        if len(out) > max_bytes:
                            raise MemoryError("OLE2 stream exceeds budget.")
                        cur = fat[cur]
                    return bytes(out)

                dir_blob = read_chain(first_dir_sect, min(8 * 1024 * 1024, budget.max_expanded_bytes))
                num_entries = len(dir_blob) // 128

                # Mini-stream container is in Root Entry (directory index 0) if present
                mini_stream = b""
                mini_fat: list[int] = []
                first_minifat = struct.unpack_from("<I", hdr, 60)[0]
                if num_entries > 0:
                    root_start = struct.unpack_from("<I", dir_blob, 116)[0]
                    root_size = struct.unpack_from("<I", dir_blob, 120)[0]
                    if root_start not in (_END_OF_CHAIN, _FREE_SECT) and root_size > 0:
                        mini_stream = read_chain(
                            root_start, min(root_size + sector_size, budget.max_expanded_bytes)
                        )[:root_size]
                    if first_minifat not in (_END_OF_CHAIN, _FREE_SECT):
                        mf_blob = read_chain(first_minifat, 2 * 1024 * 1024)
                        mini_fat = list(struct.unpack(f"<{len(mf_blob) // 4}I", mf_blob))

                for idx in range(num_entries):
                    entry_bytes = dir_blob[idx * 128 : (idx + 1) * 128]
                    if len(entry_bytes) < 128:
                        break
                    name_len = struct.unpack_from("<H", entry_bytes, 64)[0]
                    obj_type = entry_bytes[66]
                    if obj_type != 2:  # Only streams (2), skip storage/root/empty
                        continue
                    raw_name = entry_bytes[: max(0, min(64, name_len - 2))]
                    stream_name = raw_name.decode("utf-16-le", errors="replace").lstrip("\x00\x01\x05")
                    start_sec = struct.unpack_from("<I", entry_bytes, 116)[0]
                    stream_size = struct.unpack_from("<Q", entry_bytes, 120)[0] & 0xFFFFFFFF

                    if stream_size == 0:
                        continue
                    if start_sec in (_END_OF_CHAIN, _FREE_SECT):
                        outcome.corrupt_error = f"OLE2 stream {stream_name} has non-zero size but no sector chain."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        continue

                    reserve_err = budget.reserve_entry(declared_size=stream_size)
                    if reserve_err:
                        add_limit_evidence(outcome, identifier="archive_size_limit", description=reserve_err)
                        return outcome

                    if stream_size < mini_cutoff and mini_stream:
                        # Mini-stream 64-byte sectors
                        payload_buf = bytearray()
                        cur_m = start_sec
                        seen_m: set[int] = set()
                        while cur_m not in (_END_OF_CHAIN, _FREE_SECT) and len(payload_buf) < stream_size:
                            if cur_m in seen_m or (cur_m + 1) * 64 > len(mini_stream):
                                break
                            seen_m.add(cur_m)
                            payload_buf.extend(mini_stream[cur_m * 64 : (cur_m + 1) * 64])
                            cur_m = mini_fat[cur_m] if cur_m < len(mini_fat) else _END_OF_CHAIN
                        payload = bytes(payload_buf[:stream_size])
                    else:
                        payload = read_chain(start_sec, stream_size + sector_size)[:stream_size]

                    if len(payload) < stream_size:
                        outcome.corrupt_error = f"OLE2 stream {stream_name} is truncated ({len(payload)}/{stream_size} bytes)."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        continue

                    byte_err = budget.consume_bytes(len(payload))
                    if byte_err:
                        add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                        return outcome

                    # Handle Ole10Native embedded file wrapper header cleanly when present
                    if "ole10native" in stream_name.lower() and len(payload) > 12:
                        # Unwrap OLE1.0 native package after 4-byte total size + 2-byte flags + null-terminated label/src/tmp
                        nul1 = payload.find(b"\x00", 6)
                        if nul1 != -1:
                            nul2 = payload.find(b"\x00", nul1 + 1)
                            if nul2 != -1 and nul2 + 5 <= len(payload):
                                # 4-byte unk + null-term temp path + 4-byte native size + raw data
                                nul3 = payload.find(b"\x00", nul2 + 5)
                                if nul3 != -1 and nul3 + 5 <= len(payload):
                                    native_sz = struct.unpack_from("<I", payload, nul3 + 1)[0]
                                    if native_sz <= len(payload) - (nul3 + 5):
                                        payload = payload[nul3 + 5 : nul3 + 5 + native_sz]

                    with tempfile.TemporaryDirectory(prefix="sentinel_ole_") as tmp_dir:
                        tmp_root = Path(tmp_dir)
                        safe_label = stream_name if is_safe_member_name(stream_name, tmp_root) else f"ole_stream_{idx}"
                        target_file = tmp_root / "payload.bin"
                        target_file.write_bytes(payload)
                        context.inspect_extracted_member(
                            outcome, safe_label, target_file, plugin_id=self.plugin_id
                        )

        except MemoryError as exc:
            add_limit_evidence(outcome, identifier="archive_size_limit", description=str(exc))
        except (ValueError, struct.error, OSError) as exc:
            outcome.corrupt_error = f"Malformed OLE2 container: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
            outcome.entry_results.append(
                EntryResult("ole2_root", EntryOutcomeStatus.CORRUPT, detail=str(exc), plugin_id=self.plugin_id)
            )
        return outcome
