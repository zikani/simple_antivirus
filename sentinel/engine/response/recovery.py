"""Startup recovery and reconciliation for interrupted quarantine operations."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from sentinel.engine.response.quarantine import (
    QuarantineState,
    RecoverableQuarantineService,
)
from sentinel.engine.scanning.file_identity import normalize_sqlite_int64
from sentinel.engine.scanning.file_reader import compute_sha256_streaming


@dataclass(frozen=True)
class RecoveryReport:
    promoted_verified: int = 0
    finalized_restored: int = 0
    cleaned_incomplete: int = 0
    marked_failed: int = 0


def reconcile_incomplete(service: RecoverableQuarantineService) -> RecoveryReport:
    """
    Inspect entries left in transitional states (pending, stored, restore_pending)
    after crashes/interruptions and reconcile them safely.
    """
    promoted = 0
    finalized = 0
    cleaned = 0
    failed = 0

    for entry in service.list_entries(active_only=True):
        storage = Path(entry.storage_path)
        original = Path(entry.original_path)

        if entry.state in (QuarantineState.PENDING, QuarantineState.STORED):
            if storage.exists() and service.verify_entry_integrity(entry.entry_id):
                if original.exists() and not original.is_symlink():
                    # If staging completed & verified before unlink, verify identity and complete unlink safely
                    try:
                        st = os.lstat(original)
                        if (
                            entry.inode is None
                            or (
                                normalize_sqlite_int64(st.st_dev) == entry.device_id
                                and normalize_sqlite_int64(st.st_ino) == entry.inode
                                and normalize_sqlite_int64(st.st_size) == entry.size_bytes
                            )
                        ):
                            os.unlink(original)
                    except OSError:
                        pass
                service._set_state(entry.entry_id, QuarantineState.VERIFIED)
                service.audit.record(
                    action="recover",
                    entry_id=entry.entry_id,
                    original_path=entry.original_path,
                    sha256=entry.sha256,
                    state=QuarantineState.VERIFIED.value,
                    success=True,
                    details=f"Reconciled {entry.state.value} entry to verified",
                )
                promoted += 1
            else:
                # Incomplete quarantine where source is still present -> remove broken .quar artifact
                if storage.exists():
                    try:
                        storage.unlink()
                    except OSError:
                        pass
                service._set_state(entry.entry_id, QuarantineState.FAILED)
                service.audit.record(
                    action="recover",
                    entry_id=entry.entry_id,
                    original_path=entry.original_path,
                    sha256=entry.sha256,
                    state=QuarantineState.FAILED.value,
                    success=False,
                    details="Cleaned incomplete quarantine operation",
                )
                if original.exists():
                    cleaned += 1
                else:
                    failed += 1

        elif entry.state == QuarantineState.RESTORE_PENDING:
            if original.exists():
                try:
                    dest_hash, _ = compute_sha256_streaming(original)
                except OSError:
                    dest_hash = ""
                if dest_hash == entry.sha256:
                    if storage.exists():
                        try:
                            storage.unlink()
                        except OSError:
                            pass
                    service._set_state(entry.entry_id, QuarantineState.RESTORED)
                    finalized += 1
                    continue
            if storage.exists() and service.verify_entry_integrity(entry.entry_id):
                service._set_state(entry.entry_id, QuarantineState.VERIFIED)
                promoted += 1
            else:
                service._set_state(entry.entry_id, QuarantineState.FAILED)
                failed += 1

    return RecoveryReport(
        promoted_verified=promoted,
        finalized_restored=finalized,
        cleaned_incomplete=cleaned,
        marked_failed=failed,
    )
