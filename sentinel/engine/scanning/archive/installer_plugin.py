"""Bounded NSIS, Inno Setup, and PE Self-Extracting (SFX) overlay carving plugin."""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path
from typing import Optional

from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    add_limit_evidence,
)
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)

_NSIS_SIG = b"\xef\xbe\xad\xdeNullsoftInst"
_INNO_SIG = b"Inno Setup Setup Data"
_OVERLAY_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "overlay_payload.zip"),
    (b"7z\xbc\xaf\x27\x1c", "overlay_payload.7z"),
    (b"Rar!\x1a\x07", "overlay_payload.rar"),
    (b"MSCF\x00\x00\x00\x00", "overlay_payload.cab"),
)


def _pe_sections_end(data: bytes) -> Optional[int]:
    """Compute highest PointerToRawData + SizeOfRawData for a PE image."""
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    pe_off = struct.unpack_from("<I", data, 60)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    if sec_off + num_sections * 40 > len(data) or num_sections > 128:
        return None
    end_off = sec_off + num_sections * 40
    for idx in range(num_sections):
        entry = sec_off + idx * 40
        raw_sz = struct.unpack_from("<I", data, entry + 16)[0]
        raw_ptr = struct.unpack_from("<I", data, entry + 20)[0]
        if raw_ptr and raw_sz:
            end_off = max(end_off, raw_ptr + raw_sz)
    return end_off


class InstallerContainerPlugin(ArchivePlugin):
    """Detects PE SFX archive overlays (ZIP/7z/RAR/CAB) and NSIS/Inno Setup installers."""

    plugin_id = "installer"
    format_name = "Installer / PE SFX Overlay"
    supported_types = ("nsis_installer", "inno_installer", "sfx_archive")
    priority = 95

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type in self.supported_types:
            return True
        if not header.startswith(b"MZ"):
            return False
        try:
            size = os.path.getsize(path)
            if size < 512 or size > 128 * 1024 * 1024:
                return False
            with open(path, "rb") as fh:
                probe = fh.read(min(size, 2 * 1024 * 1024))
            if _NSIS_SIG in probe or _INNO_SIG in probe:
                return True
            sec_end = _pe_sections_end(probe)
            if sec_end is not None and sec_end < size:
                with open(path, "rb") as fh:
                    fh.seek(sec_end)
                    ov_head = fh.read(16384)
                return any(magic in ov_head for magic, _ in _OVERLAY_MAGICS)
        except OSError:
            return False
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
            max_carve = min(file_size, budget.max_expanded_bytes)
            if file_size > max_carve:
                add_limit_evidence(
                    outcome,
                    identifier="archive_size_limit",
                    description=f"Installer overlay size ({file_size}) exceeds carve budget ({max_carve}).",
                )
            with open(archive_path, "rb") as fh:
                head_probe = fh.read(min(file_size, 2 * 1024 * 1024))
                sec_end = _pe_sections_end(head_probe) or 0
                search_start = max(0, min(sec_end, max_carve))
                fh.seek(search_start)
                overlay = fh.read(max(0, max_carve - search_start))

            found_carved = False
            with tempfile.TemporaryDirectory(prefix="sentinel_inst_") as tmpdir:
                tmp_root = Path(tmpdir)
                for magic, out_name in _OVERLAY_MAGICS:
                    idx = overlay.find(magic)
                    if idx == -1:
                        continue
                    err = budget.consume_entry(len(overlay) - idx)
                    if err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=err)
                        return outcome
                    payload_path = tmp_root / out_name
                    payload_path.write_bytes(overlay[idx:])
                    context.inspect_extracted_member(
                        outcome,
                        out_name,
                        payload_path,
                        plugin_id=self.plugin_id,
                        extra_metadata={"sfx_offset": search_start + idx},
                    )
                    found_carved = True
                    break

                if not found_carved:
                    # NSIS or Inno Setup proprietary compressed stream
                    kind = (
                        "NSIS Nullsoft installer"
                        if _NSIS_SIG in head_probe or _NSIS_SIG in overlay
                        else "Inno Setup installer"
                    )
                    outcome.unsupported_reason = f"{kind} compressed script stream cannot be unpacked in full offline."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.unsupported_reason)
                    outcome.entry_results.append(
                        EntryResult(
                            name=kind,
                            status=EntryOutcomeStatus.UNSUPPORTED,
                            size_bytes=len(overlay),
                            detail=outcome.unsupported_reason,
                            plugin_id=self.plugin_id,
                        )
                    )
        except Exception as exc:
            outcome.corrupt_error = f"Installer container parse error: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome
