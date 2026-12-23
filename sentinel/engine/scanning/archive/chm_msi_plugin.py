"""Bounded Microsoft Compiled HTML Help (.chm ITSF) and Windows Installer (.msi) container plugin."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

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

_ITSF_MAGIC = b"ITSF"
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_EMBEDDED_PE_RE = re.compile(rb"MZ[\x00-\xff]{58,128}PE\x00\x00")
_SCRIPT_FRAGMENT_RE = re.compile(
    rb"(?is)(?:<script[^>]*>.*?</script>|mshta\s+[^\r\n<>\x00]{4,180}|powershell[^\r\n\x00]{4,220})"
)


class ChmMsiContainerPlugin(ArchivePlugin):
    """
    Inspects Microsoft Compiled HTML Help (.chm / ITSF) and Windows Installer (.msi/.msp/.mst)
    containers for embedded scripts, ActiveX/hh.exe LOLBin patterns, and PE/CAB payloads.
    """

    plugin_id = "chm_msi"
    format_name = "CHM / MSI Installer Container"
    supported_types = ("chm_help", "msi_installer")
    priority = 35  # before generic office_plugin on .msi/.msp/.mst OLE containers

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type in self.supported_types:
            return True
        if header.startswith(_ITSF_MAGIC):
            return True
        if header.startswith(_OLE_MAGIC) and path.suffix.lower() in (".msi", ".msp", ".mst"):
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
            max_read = min(file_size, budget.max_expanded_bytes, 32 * 1024 * 1024)
            if file_size > max_read:
                add_limit_evidence(
                    outcome,
                    identifier="archive_size_limit",
                    description=f"CHM/MSI container size ({file_size}) exceeds inspection cap ({max_read}).",
                )
            with open(archive_path, "rb") as fh:
                raw = fh.read(max_read)

            with tempfile.TemporaryDirectory(prefix="sentinel_chm_msi_") as tmpdir:
                tmp_root = Path(tmpdir)
                carved_any = False

                # Carve embedded CAB streams inside .msi packages if present
                cab_idx = raw.find(b"MSCF\x00\x00\x00\x00")
                if cab_idx != -1:
                    cab_slice = raw[cab_idx:]
                    err = budget.consume_entry(len(cab_slice))
                    if err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=err)
                        return outcome
                    cab_path = tmp_root / "embedded_installer.cab"
                    cab_path.write_bytes(cab_slice)
                    context.inspect_extracted_member(
                        outcome,
                        "embedded_installer.cab",
                        cab_path,
                        plugin_id=self.plugin_id,
                    )
                    carved_any = True

                # Carve bounded suspicious script blocks (CHM HTML / ActiveX / CustomAction scripts)
                all_fragments = _SCRIPT_FRAGMENT_RE.findall(raw)
                if len(all_fragments) > 16:
                    outcome.skipped_entries += len(all_fragments) - 16
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(
                        f"chm_msi_script_fragment_limit:{len(all_fragments)}"
                    )
                fragments = all_fragments[:16]
                if fragments:
                    script_blob = b"\n".join(fragments)
                    err = budget.consume_entry(len(script_blob))
                    if err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=err)
                        return outcome
                    script_path = tmp_root / "container_scripts.html"
                    script_path.write_bytes(script_blob)
                    context.inspect_extracted_member(
                        outcome,
                        "container_scripts.html",
                        script_path,
                        plugin_id=self.plugin_id,
                    )
                    carved_any = True

                # Carve embedded PE payload stubs
                for idx, m in enumerate(_EMBEDDED_PE_RE.finditer(raw)):
                    if idx >= 4:
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append("chm_msi_embedded_pe_limit:4")
                        break
                    start = m.start()
                    pe_slice = raw[start : min(len(raw), start + 4 * 1024 * 1024)]
                    err = budget.consume_entry(len(pe_slice))
                    if err:
                        add_limit_evidence(outcome, identifier="archive_limit", description=err)
                        return outcome
                    pe_path = tmp_root / f"custom_action_{idx}.exe"
                    pe_path.write_bytes(pe_slice)
                    context.inspect_extracted_member(
                        outcome,
                        pe_path.name,
                        pe_path,
                        plugin_id=self.plugin_id,
                    )
                    carved_any = True

                if raw.startswith(_ITSF_MAGIC) and not carved_any:
                    outcome.entry_results.append(
                        EntryResult(
                            name="itsf_directory",
                            status=EntryOutcomeStatus.SCANNED,
                            size_bytes=len(raw),
                            detail="ITSF header inspected without embedded script/PE anomalies.",
                            plugin_id=self.plugin_id,
                        )
                    )
                elif not carved_any:
                    outcome.entry_results.append(
                        EntryResult(
                            name=archive_path.name,
                            status=EntryOutcomeStatus.SCANNED,
                            size_bytes=len(raw),
                            detail="MSI/OLE container inspected.",
                            plugin_id=self.plugin_id,
                        )
                    )
        except Exception as exc:
            outcome.corrupt_error = f"CHM/MSI inspection failure: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome
