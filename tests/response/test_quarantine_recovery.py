"""Tests for RecoverableQuarantineService, integrity verification, collision, and crash recovery."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import pytest

from sentinel.core.database import Database
from sentinel.core.quarantine import QuarantineManager
from sentinel.engine.errors import (
    QuarantineCollisionError,
    QuarantineError,
    QuarantineIntegrityError,
)
from sentinel.engine.response.quarantine import (
    QuarantineState,
    RecoverableQuarantineService,
)
from sentinel.engine.response.recovery import reconcile_incomplete


def test_isolate_encrypts_defangs_and_restores_exact_bytes(tmp_path: Path):
    vault = tmp_path / "vault"
    service = RecoverableQuarantineService(vault, encrypt=True)

    original = tmp_path / "payload.exe"
    payload = b"MZ-simulated-executable-payload-123456"
    original.write_bytes(payload)

    entry = service.isolate(original, verdict="malicious", reason="Verified QA hash")
    assert not original.exists()
    storage = Path(entry.storage_path)
    assert storage.exists()
    assert storage.suffix == ".quar"  # Non-executable storage extension
    assert payload not in storage.read_bytes()  # Encrypted AES-GCM envelope
    assert entry.state == QuarantineState.VERIFIED
    if sys.platform != "win32":
        assert (storage.stat().st_mode & 0o777) == 0o600

    restored_path = service.restore(entry.entry_id)
    assert restored_path == original
    assert original.read_bytes() == payload
    assert not storage.exists()
    assert service.get_entry(entry.entry_id).state == QuarantineState.RESTORED


def test_restore_blocks_silent_collision_unless_overwrite(tmp_path: Path):
    service = RecoverableQuarantineService(tmp_path / "vault")
    target = tmp_path / "doc.bin"
    target.write_bytes(b"original-bytes")

    entry = service.isolate(target, verdict="malicious", reason="Test")
    # Create colliding file at original location before restore
    target.write_bytes(b"newer-user-data")

    with pytest.raises(QuarantineCollisionError):
        service.restore(entry.entry_id, overwrite=False)
    assert target.read_bytes() == b"newer-user-data"

    service.restore(entry.entry_id, overwrite=True)
    assert target.read_bytes() == b"original-bytes"


def test_integrity_mismatch_and_confirmed_delete(tmp_path: Path):
    service = RecoverableQuarantineService(tmp_path / "vault")
    target = tmp_path / "tamper.exe"
    target.write_bytes(b"authentic-payload")
    entry = service.isolate(target, verdict="malicious", reason="Test")

    # Tamper with stored encrypted .quar blob
    storage = Path(entry.storage_path)
    corrupted = bytearray(storage.read_bytes())
    corrupted[-1] ^= 0xFF
    storage.write_bytes(bytes(corrupted))

    with pytest.raises(QuarantineIntegrityError):
        service.restore(entry.entry_id)

    with pytest.raises(QuarantineError):
        service.delete(entry.entry_id, confirmed=False)

    assert service.delete(entry.entry_id, confirmed=True) is True
    assert not storage.exists()


def test_startup_recovery_reconciles_interrupted_operations(tmp_path: Path):
    service = RecoverableQuarantineService(tmp_path / "vault")
    sample = tmp_path / "interrupted.exe"
    sample.write_bytes(b"recoverable-content")

    entry = service.isolate(sample, verdict="malicious", reason="Crash sim")
    # Simulate process crash mid-isolation before final VERIFIED commit
    service._set_state(entry.entry_id, QuarantineState.STORED)

    report = reconcile_incomplete(service)
    assert report.promoted_verified == 1
    assert service.get_entry(entry.entry_id).state == QuarantineState.VERIFIED

    # Simulate broken PENDING entry with missing .quar payload -> cleans cleanly to FAILED
    sample2 = tmp_path / "broken_pending.exe"
    sample2.write_bytes(b"still-on-disk")
    entry2 = service.isolate(sample2, verdict="malicious", reason="Partial fail", remove_source=False)
    Path(entry2.storage_path).unlink()
    service._set_state(entry2.entry_id, QuarantineState.PENDING)

    report2 = reconcile_incomplete(service)
    assert report2.cleaned_incomplete == 1
    assert service.get_entry(entry2.entry_id).state == QuarantineState.FAILED


def test_quarantine_manager_facade_compatibility(tmp_path: Path):
    db = Database()
    mgr = QuarantineManager(db)
    target = tmp_path / "compat_threat.exe"
    target.write_bytes(b"compat-bytes")

    rec = mgr.quarantine(target, "KnownThreat", "QA match")
    assert rec is not None
    assert rec.quarantine_path.endswith(".quar")
    assert not target.exists()

    assert mgr.restore(rec.id) is True
    assert target.read_bytes() == b"compat-bytes"
    assert mgr.get_record(rec.id) is None


def test_quarantine_and_recovery_handle_large_unsigned_file_ids(tmp_path: Path, monkeypatch):
    service = RecoverableQuarantineService(tmp_path / "vault")
    sample = tmp_path / "large_inode_threat.exe"
    payload = b"MZ-large-ntfs-file-id-payload"
    sample.write_bytes(payload)

    real_fstat = os.fstat
    real_lstat = os.lstat

    class _LargeIdStat:
        def __init__(self, inner: os.stat_result) -> None:
            self._inner = inner
            self.st_mode = inner.st_mode
            self.st_size = inner.st_size
            self.st_dev = (1 << 63) + 77
            self.st_ino = (1 << 64) + 123456789012345
            self.st_mtime_ns = (1 << 63) + 8888

        def __getattr__(self, item: str):
            return getattr(self._inner, item)

    monkeypatch.setattr(os, "fstat", lambda fd: _LargeIdStat(real_fstat(fd)))
    monkeypatch.setattr(
        os,
        "lstat",
        lambda path, *args, **kwargs: _LargeIdStat(real_lstat(path, *args, **kwargs)),
    )

    entry = service.isolate(sample, verdict="malicious", reason="Large inode test", remove_source=False)
    assert entry.state == QuarantineState.VERIFIED
    assert entry.inode is not None

    # Also verify startup crash recovery matches normalized large stat IDs and unlinks source
    service._set_state(entry.entry_id, QuarantineState.STORED)
    report = reconcile_incomplete(service)
    assert report.promoted_verified == 1
    assert not sample.exists()

