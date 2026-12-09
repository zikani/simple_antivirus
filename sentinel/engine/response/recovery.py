"""Startup recovery and reconciliation for interrupted quarantine operations."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from sentinel.engine.response.quarantine import (
    QuarantineIntegrityError,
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


def _cleanup_orphaned_staging_files(service: RecoverableQuarantineService) -> int:
    """Remove leftover `.quar.tmp` staging artifacts created before DB commit."""
    cleaned = 0
    if not service.vault_dir.exists() or service.vault_dir.is_symlink():
        return 0
    for candidate in service.vault_dir.iterdir():
        if candidate.name.endswith(".quar.tmp") and not candidate.is_symlink() and candidate.is_file():
            try:
                candidate.unlink()
                cleaned += 1
            except OSError:
                pass
    return cleaned


def reconcile_incomplete(service: RecoverableQuarantineService) -> RecoveryReport:
    """
    Inspect entries left in transitional states (pending, stored, restore_pending)
    after crashes/interruptions and reconcile them safely.

    Recovery NEVER marks unverified bytes as RESTORED: metadata HMAC, payload
    integrity, destination file type, size, and SHA-256 must all verify before
    finalizing an interrupted restore.
    """
    promoted = 0
    finalized = 0
    cleaned = 0
    failed = 0

    with service._lock:
        cleaned += _cleanup_orphaned_staging_files(service)

    for entry in service.list_entries(active_only=True):
        storage = Path(entry.storage_path)
        original = Path(entry.original_path)

        if entry.state in (QuarantineState.PENDING, QuarantineState.STORED):
            if storage.exists() and service.verify_entry_integrity(entry.entry_id):
                if original.exists() and not original.is_symlink():
                    # If staging completed & verified before unlink, verify identity and complete unlink safely
                    try:
                        st = os.lstat(original)
                        if entry.inode is not None:
                            identity_ok = (
                                normalize_sqlite_int64(st.st_dev) == entry.device_id
                                and normalize_sqlite_int64(st.st_ino) == entry.inode
                                and normalize_sqlite_int64(st.st_size) == entry.size_bytes
                            )
                        else:
                            orig_hash, orig_size = compute_sha256_streaming(original)
                            identity_ok = (
                                orig_size == entry.size_bytes
                                and orig_hash == entry.sha256.lower()
                            )
                        if identity_ok:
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
                # Incomplete quarantine where source is still present -> remove broken .quar artifact safely inside vault
                try:
                    service._assert_inside_vault(storage)
                    if storage.exists() and not storage.is_symlink():
                        storage.unlink()
                except (QuarantineIntegrityError, OSError):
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
            try:
                service._verify_entry_metadata(entry)
                metadata_ok = True
            except QuarantineIntegrityError:
                metadata_ok = False

            dest_verified = False
            if (
                metadata_ok
                and original.exists()
                and not original.is_symlink()
                and original.is_file()
            ):
                try:
                    dest_hash, dest_size = compute_sha256_streaming(original)
                    dest_verified = (
                        dest_size == entry.size_bytes
                        and dest_hash == entry.sha256.lower()
                    )
                except OSError:
                    dest_verified = False

            if dest_verified:
                try:
                    service._assert_inside_vault(storage)
                    if storage.exists() and not storage.is_symlink():
                        storage.unlink()
                except (QuarantineIntegrityError, OSError):
                    pass
                service._set_state(entry.entry_id, QuarantineState.RESTORED)
                service.audit.record(
                    action="recover",
                    entry_id=entry.entry_id,
                    original_path=entry.original_path,
                    sha256=entry.sha256,
                    state=QuarantineState.RESTORED.value,
                    success=True,
                    details="Verified destination bytes and metadata HMAC; finalized interrupted restore",
                )
                finalized += 1
                continue

            if metadata_ok and storage.exists() and service.verify_entry_integrity(entry.entry_id):
                service._set_state(entry.entry_id, QuarantineState.VERIFIED)
                service.audit.record(
                    action="recover",
                    entry_id=entry.entry_id,
                    original_path=entry.original_path,
                    sha256=entry.sha256,
                    state=QuarantineState.VERIFIED.value,
                    success=True,
                    details="Reverted incomplete restore to verified quarantine state",
                )
                promoted += 1
            else:
                service._set_state(entry.entry_id, QuarantineState.FAILED)
                service.audit.record(
                    action="recover",
                    entry_id=entry.entry_id,
                    original_path=entry.original_path,
                    sha256=entry.sha256,
                    state=QuarantineState.FAILED.value,
                    success=False,
                    details="Interrupted restore failed integrity verification; refused to mark restored",
                )
                failed += 1

    return RecoveryReport(
        promoted_verified=promoted,
        finalized_restored=finalized,
        cleaned_incomplete=cleaned,
        marked_failed=failed,
    )
