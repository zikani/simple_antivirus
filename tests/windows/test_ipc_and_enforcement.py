"""Regression tests for Patches 08, 09, and 10: pipe transport hardening, hash-chained audit, and TamperGuard."""

from __future__ import annotations

from contextlib import closing
import ctypes
import sqlite3
from pathlib import Path

import pytest

from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.windows_service import (
    BinaryProtocolCodec,
    MessageType,
    ProtocolValidationError,
    ProtocolValidator,
    StatusCode,
    Win32NamedPipeTransport,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.tamper import TamperGuard


def test_win32_pipe_busy_retry_fail_closed_set_state_and_correlation() -> None:
    class _FakeFunc:
        def __init__(self, impl):
            self.argtypes = None
            self.restype = None
            self._impl = impl

        def __call__(self, *args):
            return self._impl(*args)

    mismatched_reply = BinaryProtocolCodec.encode_ipc_message(
        ProtocolValidator.validate_message(
            {
                "protocol_version": 2,
                "message_type": MessageType.ACK.value,
                "payload_length": 0,
                "request_id": "wrong-id-999",
                "correlation_id": "corr-1",
                "timestamp_utc_ns": 1000,
                "flags": 0,
                "status_code": StatusCode.OK.value,
                "payload": {},
            }
        )
    )

    class _BusyFakeKernel32:
        def __init__(self) -> None:
            self.attempts = 0
            self.wait_calls = 0
            self.closed = []
            self.set_state_ok = 1
            self.CreateFileW = _FakeFunc(self._create_file)
            self.WaitNamedPipeW = _FakeFunc(self._wait_pipe)
            self.GetLastError = _FakeFunc(lambda: 231)  # ERROR_PIPE_BUSY
            self.SetNamedPipeHandleState = _FakeFunc(lambda h, m, mc, ct: self.set_state_ok)
            self.WriteFile = _FakeFunc(self._write)
            self.ReadFile = _FakeFunc(self._read)
            self.CloseHandle = _FakeFunc(lambda h: self.closed.append(h) or 1)

        def _create_file(self, name, acc, share, sec, disp, flags, tmpl):
            self.attempts += 1
            if self.attempts == 1:
                return Win32NamedPipeTransport._INVALID_HANDLE_VALUE
            return 0x2_0000_0004

        def _wait_pipe(self, name, timeout_ms):
            self.wait_calls += 1
            return 1

        def _write(self, h, buf, size, written_ptr, ov):
            ctypes.cast(written_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = size
            return 1

        def _read(self, h, buf_ref, size, read_ptr, ov):
            dst = ctypes.addressof(buf_ref._obj) if hasattr(buf_ref, "_obj") else ctypes.cast(buf_ref, ctypes.c_void_p).value
            chunk = mismatched_reply[:size]
            ctypes.memmove(dst, chunk, len(chunk))
            ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = len(chunk)
            return 1

    fake_bad_state = _BusyFakeKernel32()
    fake_bad_state.attempts = 1  # succeed immediately, then fail SetNamedPipeHandleState
    fake_bad_state.set_state_ok = 0
    t_fail = Win32NamedPipeTransport(kernel32=fake_bad_state)
    assert t_fail.connect() is False
    assert fake_bad_state.closed == [0x2_0000_0004]

    fake_ok = _BusyFakeKernel32()
    with Win32NamedPipeTransport(kernel32=fake_ok) as transport:
        assert transport._handle == 0x2_0000_0004
        assert fake_ok.wait_calls == 1
        req = ProtocolValidator.validate_message(
            {
                "protocol_version": 2,
                "message_type": MessageType.HEALTH_QUERY.value,
                "payload_length": 0,
                "request_id": "req-expected-1",
                "correlation_id": "corr-1",
                "timestamp_utc_ns": 1000,
                "flags": 0,
                "status_code": StatusCode.OK.value,
                "payload": {},
            }
        )
        with pytest.raises(ProtocolValidationError) as exc:
            transport.submit_message(req)
        assert exc.value.status_code == StatusCode.MALFORMED_PAYLOAD
    assert fake_ok.closed == [0x2_0000_0004]


def test_audit_log_hash_chain_detects_tamper_and_deletion(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = ResponseAuditLog(db_path)

    for idx in range(3):
        audit.record(
            action="quarantine",
            entry_id=f"q-{idx}",
            original_path=f"/tmp/f{idx}.exe",
            sha256=f"{idx}" * 64,
            state="verified",
            success=True,
            details=f"item {idx}",
        )

    assert audit.verify_chain() == (True, None)

    # Deleting a middle record breaks hash chain
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("DELETE FROM response_audit_log WHERE entry_id = 'q-1'")
        conn.commit()
    ok, reason = audit.verify_chain()
    assert ok is False
    assert "chain break" in (reason or "").lower()


def test_tamper_guard_detects_and_repairs_corrupted_definitions_lkg(tmp_path: Path) -> None:
    db_path = tmp_path / "defs.db"
    lkg_dir = tmp_path / "definitions_lkg"
    store = DefinitionStore(db_path)
    store.set_version("1.5.0")

    updater = DefinitionUpdater(store, backup_dir=lkg_dir)
    updater._snapshot_database(db_path, updater.lkg_path)

    policy_file = tmp_path / "policy.json"
    policy_file.write_text('{"mode": "telemetry_only"}', encoding="utf-8")

    engine = SentinelEngine(definition_store=store)

    # Corrupt live definition database after engine initialized
    db_path.write_bytes(b"NOT_A_VALID_SQLITE_HEADER_CORRUPTED")

    report_detect = engine.verify_integrity(policy_path=policy_file, repair=False)
    assert report_detect.healthy is False
    assert any("definitions_store" in issue for issue in report_detect.issues)

    # Auto-repair from LKG recovers database cleanly
    report_repaired = engine.verify_integrity(policy_path=policy_file, repair=True)
    assert report_repaired.healthy is True
    assert "definitions_store" in report_repaired.repaired_components
    assert store.version == "1.5.0"

    # Tampered/corrupted policy JSON flagged without repair
    policy_file.write_text("{corrupt json", encoding="utf-8")
    guard = TamperGuard(definition_store=store, policy_path=policy_file, lkg_dir=lkg_dir)
    report_bad_pol = guard.verify(repair=False)
    assert report_bad_pol.healthy is False
    assert any("policy_config" in issue for issue in report_bad_pol.issues)
