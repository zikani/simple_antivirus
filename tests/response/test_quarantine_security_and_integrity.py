"""Regression tests for Patches 03 and 04: vault ACL fail-closed security & restore integrity."""

from __future__ import annotations

from contextlib import closing
import ctypes
from ctypes import wintypes
import sqlite3
import sys
from pathlib import Path

import pytest

from sentinel.core.database import Database
from sentinel.core.quarantine import QuarantineManager
from sentinel.engine.errors import (
    QuarantineError,
    QuarantineIntegrityError,
    QuarantineSecurityError,
)
from sentinel.engine.response.quarantine import (
    _ACCESS_ALLOWED_ACE,
    _WIN_SE_DACL_PROTECTED,
    RecoverableQuarantineService,
    _verify_windows_dacl_and_owner,
)


def test_quarantine_windows_dacl_and_owner_verification_mocked(tmp_path: Path) -> None:
    target = tmp_path / "vault_target"
    target.mkdir()

    class _FakeFunc:
        def __init__(self, impl) -> None:
            self.argtypes = None
            self.restype = None
            self._impl = impl

        def __call__(self, *args):
            return self._impl(*args)

    # Craft real in-memory ACCESS_ALLOWED_ACE buffers to exercise _verify_windows_dacl_and_owner
    class _FakeAdvapi:
        def __init__(self, *, owner: str, sids: list[str], protected: bool, rc: int = 0) -> None:
            self.owner = owner
            self.sids = sids
            self.protected = protected
            self.rc = rc
            self._aces = [(_ACCESS_ALLOWED_ACE(), sid) for sid in sids]
            self._allocs = []
            self.GetNamedSecurityInfoW = _FakeFunc(self._get_named_security_info)
            self.GetSecurityDescriptorControl = _FakeFunc(self._get_sd_control)
            self.GetAclInformation = _FakeFunc(self._get_acl_info)
            self.GetAce = _FakeFunc(self._get_ace)
            self.ConvertSidToStringSidW = _FakeFunc(self._convert_sid_to_str)

        def _get_named_security_info(
            self, path, obj_type, sec_info, p_owner, p_group, p_dacl, p_sacl, p_sd
        ):
            if self.rc != 0:
                return self.rc
            ctypes.cast(p_owner, ctypes.POINTER(ctypes.c_void_p))[0] = 0x1001
            ctypes.cast(p_dacl, ctypes.POINTER(ctypes.c_void_p))[0] = 0x2001
            ctypes.cast(p_sd, ctypes.POINTER(ctypes.c_void_p))[0] = 0x3001
            return 0

        def _get_sd_control(self, p_sd, p_ctrl, p_rev):
            ctrl_val = _WIN_SE_DACL_PROTECTED if self.protected else 0
            ctypes.cast(p_ctrl, ctypes.POINTER(wintypes.WORD))[0] = ctrl_val
            return 1

        def _get_acl_info(self, p_dacl, p_info, size, info_class):
            info = ctypes.cast(p_info, ctypes.POINTER(ctypes.c_uint32))
            info[0] = len(self.sids)
            return 1

        def _get_ace(self, p_dacl, idx, p_ace_ptr):
            ace_obj, _ = self._aces[idx]
            ctypes.cast(p_ace_ptr, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(ace_obj)
            return 1

        def _convert_sid_to_str(self, psid, p_str):
            val = psid if isinstance(psid, int) else ctypes.cast(psid, ctypes.c_void_p).value
            if val == 0x1001:
                resolved = self.owner
            else:
                resolved = self.owner
                for ace_obj, sid_str in self._aces:
                    if val == ctypes.addressof(ace_obj) + _ACCESS_ALLOWED_ACE.SidStart.offset:
                        resolved = sid_str
                        break
            buf = ctypes.create_unicode_buffer(resolved)
            self._allocs.append(buf)
            ctypes.cast(p_str, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(buf)
            return 1

    class _FakeKernel32:
        def __init__(self) -> None:
            self.LocalFree = _FakeFunc(lambda ptr: 0)

    user_sid = "S-1-5-21-1000-1000-1000-1001"
    adv_ok = _FakeAdvapi(
        owner=user_sid,
        sids=["S-1-5-18", "S-1-5-32-544", user_sid],
        protected=True,
    )
    # 1. Valid protected DACL + trusted owner passes cleanly
    _verify_windows_dacl_and_owner(
        target, advapi32=adv_ok, kernel32=_FakeKernel32(), expected_user_sid=user_sid
    )

    # 2. Unprotected DACL (inheritance enabled) fails closed
    adv_unprot = _FakeAdvapi(
        owner=user_sid,
        sids=["S-1-5-18", user_sid],
        protected=False,
    )
    with pytest.raises(QuarantineSecurityError):
        _verify_windows_dacl_and_owner(
            target, advapi32=adv_unprot, kernel32=_FakeKernel32(), expected_user_sid=user_sid
        )

    # 3. Broad Everyone SID (S-1-1-0) in DACL fails closed
    adv_everyone = _FakeAdvapi(
        owner=user_sid,
        sids=["S-1-5-18", "S-1-1-0"],
        protected=True,
    )
    with pytest.raises(QuarantineSecurityError):
        _verify_windows_dacl_and_owner(
            target, advapi32=adv_everyone, kernel32=_FakeKernel32(), expected_user_sid=user_sid
        )

    # 4. Untrusted foreign owner fails closed
    adv_bad_owner = _FakeAdvapi(
        owner="S-1-5-21-9999-9999-9999-5000",
        sids=["S-1-5-18"],
        protected=True,
    )
    with pytest.raises(QuarantineSecurityError):
        _verify_windows_dacl_and_owner(
            target, advapi32=adv_bad_owner, kernel32=_FakeKernel32(), expected_user_sid=user_sid
        )


def test_quarantine_posix_weak_permissions_fail_closed(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("POSIX permission bit test")
    vault = tmp_path / "vault"
    svc = RecoverableQuarantineService(vault)
    (vault / ".vault.key").chmod(0o644)
    with pytest.raises(QuarantineSecurityError):
        svc.verify_vault_security()


def test_quarantine_metadata_hmac_verification_and_unverified_restore(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    svc = RecoverableQuarantineService(vault, encrypt=True)

    sample = tmp_path / "artifact.bin"
    payload = b"recoverable-quarantine-content"
    sample.write_bytes(payload)

    entry = svc.isolate(sample, verdict="suspicious", reason="heuristic match")
    assert len(entry.metadata_hmac) == 64
    assert len(entry.sha256) == 64
    assert not sample.exists()

    # Tamper metadata sha256 directly in SQLite without updating metadata_hmac
    with closing(sqlite3.connect(svc.db_path)) as conn:
        conn.execute(
            "UPDATE quarantine_entries SET sha256 = ? WHERE entry_id = ?",
            ("f" * 64, entry.entry_id),
        )
        conn.commit()

    restore_target = tmp_path / "restored.bin"
    with pytest.raises(QuarantineIntegrityError):
        svc.restore(entry.entry_id)
    assert not sample.exists()

    # Restore original tampered metadata hash back OR verify unverified recovery behavior when HMAC mismatches:
    # Since AES-GCM binds sha256 as AAD, first test corrupted metadata_hmac while sha256 remains intact!
    with closing(sqlite3.connect(svc.db_path)) as conn:
        conn.execute(
            "UPDATE quarantine_entries SET sha256 = ?, metadata_hmac = ? WHERE entry_id = ?",
            (entry.sha256, "0" * 64, entry.entry_id),
        )
        conn.commit()

    with pytest.raises(QuarantineIntegrityError):
        svc.restore(entry.entry_id)

    # Unverified recovery disabled unless allow_unverified=True explicitly
    with pytest.raises(QuarantineError):
        svc.restore_unverified(
            entry.entry_id, allow_unverified=False, destination_override=restore_target
        )

    recovered = svc.restore_unverified(
        entry.entry_id, allow_unverified=True, destination_override=restore_target
    )
    assert recovered == restore_target
    assert restore_target.read_bytes() == payload


def test_legacy_quarantine_manager_refuses_unverified_restore_by_default(
    tmp_path: Path, monkeypatch
) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    monkeypatch.setattr("sentinel.core.database.database_path", lambda: tmp_path / "sentinel.db")
    monkeypatch.setattr("sentinel.core.quarantine.quarantine_dir", lambda: vault)

    db = Database()
    qm = QuarantineManager(db)

    # Inject legacy plaintext artifact inside vault lacking trusted sha256 hash
    fake_qpath = vault / "legacy_blob.quar"
    fake_qpath.write_bytes(b"legacy-bytes")
    orig_dest = tmp_path / "orig.exe"
    rec_id = db.add_quarantine_record(
        original_path=str(orig_dest),
        quarantine_path=str(fake_qpath),
        filename="orig.exe",
        threat_type="suspicious",
        reason="legacy",
        sha256="",
    )

    assert qm.restore(rec_id) is False
    assert not orig_dest.exists()

    assert qm.restore_unverified(rec_id, allow_unverified=True) is True
    assert orig_dest.read_bytes() == b"legacy-bytes"
