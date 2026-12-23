"""Bounded PyInstaller PE overlay (CArchive MEI cookie) extraction plugin."""

from __future__ import annotations

import os
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Optional

from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    add_limit_evidence,
    add_traversal_evidence,
    is_safe_member_name,
)
from sentinel.engine.scanning.archive.result import ArchiveScanOutcome

_MEI_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"


def _find_pyinstaller_cookie(fh, file_size: int) -> Optional[tuple[int, int, int]]:
    """
    Locate trailing PyInstaller CArchive cookie and return
    (pkg_len, toc_offset, toc_len).
    Supports both 24-byte (v2.0) and 88-byte (v2.1+ with pylibname) cookies.
    """
    tail_sz = min(file_size, 4096)
    if tail_sz < 24:
        return None
    fh.seek(file_size - tail_sz)
    tail = fh.read(tail_sz)
    idx = tail.rfind(_MEI_COOKIE)
    if idx == -1:
        return None
    rem = len(tail) - idx
    if rem >= 88:
        pkg_len, toc_off, toc_len, _pyvers = struct.unpack_from("!IIII", tail, idx + 8)
        return pkg_len, toc_off, toc_len
    if rem >= 24:
        pkg_len, toc_off, toc_len, _pyvers = struct.unpack_from("!IIII", tail, idx + 8)
        return pkg_len, toc_off, toc_len
    return None


class PyInstallerArchivePlugin(ArchivePlugin):
    """
    Inspects PyInstaller bundled executables by verifying the MEI CArchive cookie,
    walking the TOC within ResourceBudget, and scanning extracted scripts/binaries.
    """

    plugin_id = "pyinstaller"
    format_name = "PyInstaller CArchive Bundle"
    supported_types = ("pe_executable", "elf_binary", "pyinstaller_bundle")
    priority = 90

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type == "pyinstaller_bundle":
            return True
        if file_type not in ("pe_executable", "elf_binary", "mz_binary") and not header.startswith((b"MZ", b"\x7fELF")):
            return False
        try:
            file_size = os.path.getsize(path)
            if file_size < 24:
                return False
            with open(path, "rb") as fh:
                return _find_pyinstaller_cookie(fh, file_size) is not None
        except OSError:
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
                cookie = _find_pyinstaller_cookie(fh, file_size)
                if cookie is None:
                    outcome.corrupt_error = "PyInstaller CArchive cookie missing or unreadable."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome
                pkg_len, toc_off, toc_len = cookie
                if pkg_len > file_size or toc_off + toc_len > pkg_len or toc_len > 16 * 1024 * 1024:
                    outcome.corrupt_error = "PyInstaller CArchive cookie offsets exceed package bounds."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                pkg_start = file_size - pkg_len
                toc_abs = pkg_start + toc_off
                toc_end = toc_abs + toc_len
                fh.seek(toc_abs)

                # Walk TOCEntry headers: !IIIIBB{name} padded to multiple of 16
                while fh.tell() + 18 <= toc_end:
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

                    entry_pos = fh.tell()
                    entry_hdr = fh.read(18)
                    struct_len, dpos, dlen, ulen, cflag, _typecd = struct.unpack("!IIIIBB", entry_hdr)
                    if struct_len < 18 or entry_pos + struct_len > toc_end:
                        outcome.corrupt_error = "Corrupt PyInstaller TOCEntry struct length."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    name_raw = fh.read(struct_len - 18)
                    member_name = name_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

                    if ulen > 0 and (ulen / max(1, dlen)) > budget.max_compression_ratio:
                        add_limit_evidence(
                            outcome,
                            identifier="archive_compression_ratio",
                            description=f"PyInstaller entry compression ratio exceeded on {member_name}.",
                        )
                        return outcome

                    reserve_err = budget.reserve_entry(declared_size=ulen)
                    if reserve_err:
                        add_limit_evidence(outcome, identifier="archive_size_limit", description=reserve_err)
                        return outcome

                    data_abs = pkg_start + dpos
                    if data_abs + dlen > file_size:
                        outcome.corrupt_error = f"PyInstaller entry {member_name} extends beyond EOF."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    next_toc = entry_pos + struct_len
                    with tempfile.TemporaryDirectory(prefix="sentinel_pyi_") as tmp_dir:
                        tmp_root = Path(tmp_dir)
                        if not is_safe_member_name(member_name, tmp_root):
                            add_traversal_evidence(outcome, member_name=member_name, plugin_id=self.plugin_id)
                        else:
                            fh.seek(data_abs)
                            raw_blob = fh.read(dlen)
                            if cflag == 1:
                                dec = zlib.decompressobj()
                                payload = dec.decompress(raw_blob, budget.max_entry_bytes + 1)
                                if len(payload) > budget.max_entry_bytes:
                                    add_limit_evidence(
                                        outcome,
                                        identifier="archive_size_limit",
                                        description=f"PyInstaller entry {member_name} exceeded max_entry_bytes.",
                                    )
                                    return outcome
                                if not dec.eof or len(payload) != ulen:
                                    outcome.corrupt_error = (
                                        f"Truncated or size-mismatched PyInstaller entry {member_name}."
                                    )
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                                    return outcome
                            else:
                                payload = raw_blob
                            byte_err = budget.consume_bytes(len(payload))
                            if byte_err:
                                add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                                return outcome
                            target_file = tmp_root / "payload.bin"
                            target_file.write_bytes(payload)
                            context.inspect_extracted_member(
                                outcome, member_name, target_file, plugin_id=self.plugin_id
                            )
                    fh.seek(next_toc)

                if fh.tell() < toc_end:
                    outcome.corrupt_error = "Truncated trailing PyInstaller TOC entry bytes."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)

        except (zlib.error, struct.error, OSError, ValueError) as exc:
            outcome.corrupt_error = f"Malformed PyInstaller archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome
