"""Bounded Linux/Unix package container inspection plugin (.deb `ar` and `.rpm`)."""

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
from sentinel.engine.scanning.archive.result import ArchiveScanOutcome

_AR_MAGIC = b"!<arch>\n"
_RPM_MAGIC = b"\xed\xab\xee\xdb"


class PackageContainerPlugin(ArchivePlugin):
    """Inspects Debian (.deb `ar`) members and RPM (.rpm Lead+Header) payload sections."""

    plugin_id = "pkg"
    format_name = "OS Package Container (DEB/RPM)"
    supported_types = ("deb_package", "rpm_package")
    priority = 60

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        return (
            file_type in self.supported_types
            or header.startswith(_AR_MAGIC)
            or header.startswith(_RPM_MAGIC)
        )

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome(plugin_id=self.plugin_id)
        budget = context.budget

        depth_err = budget.check_depth()
        if depth_err:
            add_limit_evidence(outcome, identifier="archive_max_depth", description=depth_err)
            return outcome

        try:
            with open(archive_path, "rb") as fh:
                magic = fh.read(8)
            if magic == _AR_MAGIC:
                return self._scan_deb_ar(archive_path, context, outcome)
            if magic[:4] == _RPM_MAGIC:
                return self._scan_rpm(archive_path, context, outcome)
            outcome.corrupt_error = "Unsupported OS package header."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
            return outcome
        except Exception as exc:
            outcome.corrupt_error = f"Package container parse failure: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
            return outcome

    def _scan_deb_ar(
        self,
        archive_path: Path,
        context: ArchiveScanContext,
        outcome: ArchiveScanOutcome,
    ) -> ArchiveScanOutcome:
        budget = context.budget
        file_size = os.path.getsize(archive_path)
        with tempfile.TemporaryDirectory(prefix="sentinel_deb_") as tmpdir:
            tmp_root = Path(tmpdir)
            with open(archive_path, "rb") as fh:
                if fh.read(8) != _AR_MAGIC:
                    outcome.corrupt_error = "Invalid ar header."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome
                pos = 8
                while pos + 60 <= file_size:
                    time_err = budget.check_timeout()
                    if time_err:
                        add_limit_evidence(outcome, identifier="archive_timeout", description=time_err)
                        return outcome
                    hdr_err = budget.consume_header()
                    if hdr_err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=hdr_err)
                        return outcome

                    fh.seek(pos)
                    hdr = fh.read(60)
                    if len(hdr) < 60 or hdr[58:60] != b"`\n":
                        outcome.corrupt_error = "Corrupt ar member header."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    raw_name = hdr[:16].decode("ascii", errors="replace").strip()
                    member_name = raw_name.rstrip("/").split("\x00", 1)[0]
                    size_str = hdr[48:58].decode("ascii", errors="replace").strip()
                    try:
                        member_size = int(size_str)
                    except ValueError:
                        outcome.corrupt_error = f"Invalid ar size for {member_name}."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    data_start = pos + 60
                    if data_start + member_size > file_size:
                        outcome.corrupt_error = f"Truncated ar member {member_name}."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    if not is_safe_member_name(member_name or "member", tmp_root):
                        add_traversal_evidence(outcome, member_name=member_name, plugin_id=self.plugin_id)
                        pos = data_start + member_size + (member_size & 1)
                        continue

                    lim_err = budget.consume_entry(member_size)
                    if lim_err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=lim_err)
                        return outcome

                    fh.seek(data_start)
                    member_bytes = fh.read(member_size)
                    dest = tmp_root / Path(member_name).name
                    dest.write_bytes(member_bytes)
                    context.inspect_extracted_member(
                        outcome,
                        member_name,
                        dest,
                        plugin_id=self.plugin_id,
                    )
                    pos = data_start + member_size + (member_size & 1)
                if pos < file_size:
                    outcome.corrupt_error = "Truncated trailing ar header bytes."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome

    def _scan_rpm(
        self,
        archive_path: Path,
        context: ArchiveScanContext,
        outcome: ArchiveScanOutcome,
    ) -> ArchiveScanOutcome:
        budget = context.budget
        file_size = os.path.getsize(archive_path)
        if file_size < 96:
            outcome.corrupt_error = "Truncated RPM lead (<96 bytes)."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
            return outcome

        with open(archive_path, "rb") as fh:
            lead = fh.read(96)
            if lead[:4] != _RPM_MAGIC:
                outcome.corrupt_error = "Invalid RPM magic."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            # Skip Signature header & Primary header blocks (each starts with 8e ad e8 01)
            pos = 96
            for _ in range(2):
                if pos + 16 > file_size:
                    break
                fh.seek(pos)
                hdr = fh.read(16)
                if hdr[:4] != b"\x8e\xad\xe8\x01":
                    break
                nindex, hsize = struct.unpack_from(">II", hdr, 8)
                block_end = pos + 16 + (nindex * 16) + hsize
                if pos == 96:
                    block_end = (block_end + 7) & ~7
                pos = min(file_size, block_end)

            rem = file_size - pos
            if rem <= 0:
                outcome.corrupt_error = "RPM payload empty."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            fh.seek(pos)
            payload_head = fh.read(min(rem, 16))
            payload_name = "rpm_payload.bin"
            if payload_head.startswith(b"\x1f\x8b"):
                payload_name = "rpm_payload.cpio.gz"
            elif payload_head.startswith(b"\xfd7zXZ\x00"):
                payload_name = "rpm_payload.cpio.xz"
            elif payload_head.startswith(b"BZh"):
                payload_name = "rpm_payload.cpio.bz2"

            lim_err = budget.consume_entry(min(rem, budget.max_expanded_bytes))
            if lim_err:
                add_limit_evidence(outcome, identifier="archive_limit", description=lim_err)
                return outcome

            fh.seek(pos)
            with tempfile.TemporaryDirectory(prefix="sentinel_rpm_") as tmpdir:
                out_file = Path(tmpdir) / payload_name
                out_file.write_bytes(fh.read(min(rem, budget.max_expanded_bytes)))
                context.inspect_extracted_member(
                    outcome,
                    payload_name,
                    out_file,
                    plugin_id=self.plugin_id,
                )
        return outcome
