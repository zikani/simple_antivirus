"""Bounded Microsoft OneNote (.one) section parser for embedded FileDataStoreObject attachments."""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path

from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    add_limit_evidence,
)
from sentinel.engine.scanning.archive.result import ArchiveScanOutcome

# MS-ONESTORE Header.guidFileType = {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}
_ONENOTE_MAGIC = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"
# FileDataStoreObject.guidHeader = {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}
_FILEDATASTORE_GUID = b"\xe7\x16\xe3\xbd\x65\x26\x11\x45\xa4\xc4\x8d\x4d\x0b\x7a\x9e\xac"


class OneNoteContainerPlugin(ArchivePlugin):
    """Extracts embedded FileDataStoreObject attachments from Microsoft OneNote (.one) packages."""

    plugin_id = "onenote"
    format_name = "Microsoft OneNote Package"
    supported_types = ("onenote_package",)
    priority = 80

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        return file_type == "onenote_package" or header.startswith(_ONENOTE_MAGIC)

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome(plugin_id=self.plugin_id)
        budget = context.budget

        depth_err = budget.check_depth()
        if depth_err:
            add_limit_evidence(outcome, identifier="archive_max_depth", description=depth_err)
            return outcome

        try:
            file_size = os.path.getsize(archive_path)
            if file_size > budget.max_expanded_bytes:
                add_limit_evidence(
                    outcome,
                    identifier="archive_size_limit",
                    description=f"OneNote package size ({file_size}) exceeds scan budget ({budget.max_expanded_bytes}).",
                )
                return outcome
            if file_size < 16:
                outcome.corrupt_error = "Truncated OneNote file header."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            raw = archive_path.read_bytes()
            if not raw.startswith(_ONENOTE_MAGIC):
                outcome.corrupt_error = "Invalid OneNote header GUID."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            pos = 0
            idx = 0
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

                found = raw.find(_FILEDATASTORE_GUID, pos)
                if found == -1:
                    break
                # MS-ONESTORE FileDataStoreObject layout:
                # 16B guidHeader | 8B cbLength | 4B unused | 8B reserved | cbLength bytes FileData
                if found + 36 > len(raw):
                    outcome.corrupt_error = "Truncated OneNote FileDataStoreObject header."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                cb_length = struct.unpack_from("<Q", raw, found + 16)[0]
                data_start = found + 36
                if data_start + cb_length > len(raw):
                    outcome.corrupt_error = "OneNote FileDataStoreObject payload extends beyond EOF."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                reserve_err = budget.reserve_entry(declared_size=cb_length)
                if reserve_err:
                    add_limit_evidence(outcome, identifier="archive_size_limit", description=reserve_err)
                    return outcome
                byte_err = budget.consume_bytes(cb_length)
                if byte_err:
                    add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                    return outcome

                payload = raw[data_start : data_start + cb_length]
                with tempfile.TemporaryDirectory(prefix="sentinel_one_") as tmp_dir:
                    target_file = Path(tmp_dir) / "attachment.bin"
                    target_file.write_bytes(payload)
                    context.inspect_extracted_member(
                        outcome, f"onenote_attachment_{idx}", target_file, plugin_id=self.plugin_id
                    )

                idx += 1
                pos = data_start + cb_length
        except (struct.error, OSError, ValueError) as exc:
            outcome.corrupt_error = f"Malformed OneNote container: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome
