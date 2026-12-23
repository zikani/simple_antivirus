"""Tests for PR #12 transport hardening, EventNormalizer v2, and non-disk registry routing."""

from __future__ import annotations

import json
import os
import socket
import threading
import time

from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.event_normalizer import (
    NORMALIZED_EVENT_SCHEMA_VERSION,
    EventNormalizer,
    IdentityConfidence,
    NormalizedEventType,
)
from sentinel.engine.integrations.windows_events import WindowsEventCorrelator
from sentinel.engine.integrations.windows_service import (
    PROTOCOL_VERSION,
    BinaryProtocolCodec,
    DriverMessage,
    EventFlag,
    EventSequenceTracker,
    FileIdentity,
    MessageType,
    StatusCode,
    UnixDomainServiceTransport,
    WindowsServiceBridge,
)


def test_native_transport_poll_event_accepts_process_event() -> None:
    proc_msg = DriverMessage(
        protocol_version=PROTOCOL_VERSION,
        message_type=MessageType.PROCESS_EVENT,
        payload_length=0,
        request_id="proc-1",
        correlation_id="corr-proc-1",
        timestamp_utc_ns=time.time_ns(),
        flags=int(EventFlag.EXECUTE_INTENT),
        payload={
            "process_event": {
                "process_event": "create",
                "process_id": 4100,
                "parent_process_id": 400,
                "create_time_100ns": 133800000000000000,
                "image_path": r"C:\Program Files\App\worker.exe",
            }
        },
    )
    encoded = BinaryProtocolCodec.encode_ipc_message(proc_msg)

    srv_sock, cli_sock = socket.socketpair()
    srv_sock.settimeout(2.0)
    cli_sock.settimeout(2.0)

    def _serve_once() -> None:
        buf = bytearray()
        while len(buf) < BinaryProtocolCodec.IPC_MESSAGE_SIZE:
            part = srv_sock.recv(BinaryProtocolCodec.IPC_MESSAGE_SIZE - len(buf))
            if not part:
                return
            buf.extend(part)
        srv_sock.sendall(encoded)

    t = threading.Thread(target=_serve_once, daemon=True)
    t.start()
    try:
        transport = UnixDomainServiceTransport("/tmp/unused.sock", timeout_seconds=2.0)
        transport._sock = cli_sock
        polled = transport.poll_event()
        assert polled is not None
        assert polled.message_type == MessageType.PROCESS_EVENT
        assert polled.payload["process_event"]["process_id"] == 4100
    finally:
        srv_sock.close()
        cli_sock.close()
        t.join(timeout=1.0)


def test_sequence_tracker_and_bridge_gap_replay_and_reconnect_metrics() -> None:
    tracker = EventSequenceTracker(max_seen_ids=128)
    ts = 1_700_000_000_000_000_000

    msg1 = DriverMessage(
        protocol_version=PROTOCOL_VERSION,
        message_type=MessageType.FILE_EVENT,
        payload_length=2,
        request_id="r1",
        correlation_id="stream-a",
        timestamp_utc_ns=ts,
        payload={"sequence": 1, "operation": "create"},
        file_identity=FileIdentity(path="C:\\temp\\a.bin", volume_serial=1, file_id="1", size_bytes=10, mtime_ns=1),
    )
    ok1, eid1, _ = tracker.observe(msg1, reject_replays=True)
    ok1_dup, eid1_dup, reason_dup = tracker.observe(msg1, reject_replays=True)
    assert ok1 is True
    assert eid1 == eid1_dup
    assert ok1_dup is False
    assert "Replay detected" in reason_dup

    # Skip sequence 2 and deliver sequence 3 -> gap=1
    msg3 = DriverMessage(
        protocol_version=PROTOCOL_VERSION,
        message_type=MessageType.FILE_EVENT,
        payload_length=2,
        request_id="r3",
        correlation_id="stream-a",
        timestamp_utc_ns=ts + 1,
        payload={"sequence": 3, "operation": "create"},
        file_identity=FileIdentity(path="C:\\temp\\b.bin", volume_serial=1, file_id="2", size_bytes=10, mtime_ns=1),
    )
    ok3, _, _ = tracker.observe(msg3, reject_replays=True)
    assert ok3 is True
    snap = tracker.snapshot()
    assert snap["sequence_gaps"] == 1
    assert snap["event_loss_count"] == 1
    assert snap["replay_rejections"] == 1
    assert snap["reconciliation_needed"] is True

    bridge = WindowsServiceBridge(queue_capacity=16, reject_replays=True)
    bridge.start()
    assert bridge.submit_message(msg1) == StatusCode.OK
    assert bridge.submit_message(msg1) == StatusCode.POLICY_REJECTED
    assert bridge.submit_message(msg3) == StatusCode.OK
    bridge.restart()
    t_metrics = bridge.get_transport_metrics()
    assert t_metrics["sequence_gaps"] == 1
    assert t_metrics["replay_rejections"] == 1
    assert t_metrics["reconciliations_triggered"] >= 2


def test_event_normalizer_v2_and_correlator_routes_registry_without_os_lstat(monkeypatch) -> None:
    reg_msg = DriverMessage(
        protocol_version=PROTOCOL_VERSION,
        message_type=MessageType.FILE_EVENT,
        payload_length=64,
        request_id="reg-evt-1",
        correlation_id="corr-reg-1",
        timestamp_utc_ns=time.time_ns(),
        flags=int(EventFlag.PROCESS_PROTECT),
        file_identity=FileIdentity(
            path=r"HKLM\System\CurrentControlSet\Services\SentinelService",
            volume_serial=1,
            file_id="0001",
            size_bytes=0,
            mtime_ns=0,
        ),
        payload={
            "operation": "registry_set_value",
            "sequence": 10,
            "registry_event": {
                "hive": "HKLM",
                "key_path": r"HKLM\System\CurrentControlSet\Services\SentinelService",
                "operation": "set_value",
                "value_name": "Start",
                "value_data": "4",
                "prior_value_data": "2",
            },
            "process_context": {
                "process_id": 6200,
                "parent_process_id": 1024,
                "create_time_100ns": 133800000000111111,
                "image_path": r"C:\Users\Public\tamper.exe",
            },
        },
    )

    norm = EventNormalizer.from_driver_message(reg_msg)
    assert norm.schema_version == NORMALIZED_EVENT_SCHEMA_VERSION
    assert norm.event_type == NormalizedEventType.REGISTRY_OP
    assert norm.process.identity_confidence == IdentityConfidence.KERNEL_VERIFIED
    assert norm.target.object_type == "registry"
    assert norm.target.registry_hive == "HKLM"
    assert norm.target.value_name == "Start"

    # Unknown / missing process metadata preserves explicit "unknown" semantics
    bare_msg = DriverMessage(
        protocol_version=PROTOCOL_VERSION,
        message_type=MessageType.FILE_EVENT,
        payload_length=0,
        request_id="bare-1",
        correlation_id="corr-bare",
        timestamp_utc_ns=time.time_ns(),
        flags=int(EventFlag.MODIFIED),
    )
    bare_norm = EventNormalizer.from_driver_message(bare_msg)
    assert bare_norm.process.image_path == "unknown"
    assert bare_norm.process.identity_confidence == IdentityConfidence.UNKNOWN
    assert bare_norm.incomplete is True
    assert "missing_process_context" in bare_norm.incomplete_reasons

    # Registry event inside correlator MUST NOT call os.lstat (disk TOCTOU check)
    engine = SentinelEngine.default()
    bridge = WindowsServiceBridge(queue_capacity=32)
    bridge.start()
    correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=0.0)

    def _fail_lstat(*_a, **_kw):  # pragma: no cover
        raise AssertionError("os.lstat should never be called for REGISTRY_OP events")

    monkeypatch.setattr(os, "lstat", _fail_lstat)
    try:
        rec = correlator.process_message(reg_msg)
        assert rec.outcome.value in ("suspicious", "clean")
        assert "registry" in rec.reason.lower() or "sentinel" in rec.reason.lower()
        assert correlator.get_metrics().registry_events == 1
        tl = engine.get_incident_timeline(limit=10)
        assert tl["summary"]["total_recorded"] >= 1
        assert tl["events"][0]["event_type"] == "registry_op"
        # JSON serializable check
        assert json.dumps(norm.to_dict())
    finally:
        correlator.close()
        engine.shutdown()


def test_unix_transport_disconnect_partial_eof_timeout_and_reconnect() -> None:
    import pytest
    from sentinel.engine.integrations.windows.protocol import ProtocolValidationError

    # 1. Partial frame EOF disconnects cleanly and drops socket reference
    srv_sock, cli_sock = socket.socketpair()
    srv_sock.settimeout(2.0)
    cli_sock.settimeout(2.0)

    def _send_partial_and_close() -> None:
        buf = bytearray()
        while len(buf) < BinaryProtocolCodec.IPC_MESSAGE_SIZE:
            part = srv_sock.recv(BinaryProtocolCodec.IPC_MESSAGE_SIZE - len(buf))
            if not part:
                break
            buf.extend(part)
        srv_sock.sendall(b"\x01\x02\x03\x04")
        srv_sock.close()

    t = threading.Thread(target=_send_partial_and_close, daemon=True)
    t.start()
    transport = UnixDomainServiceTransport("/tmp/nonexistent-sentinel.sock", timeout_seconds=1.0)
    transport._sock = cli_sock
    with pytest.raises(ProtocolValidationError) as exc_info:
        transport.poll_event()
    assert exc_info.value.status_code == StatusCode.DISCONNECTED
    assert transport._sock is None
    t.join(timeout=1.0)

    # 2. Timeout disconnects cleanly without leaking socket
    srv2, cli2 = socket.socketpair()
    cli2.settimeout(0.05)
    transport._sock = cli2
    try:
        with pytest.raises(ProtocolValidationError) as exc_to:
            transport.poll_event()
        assert exc_to.value.status_code == StatusCode.DISCONNECTED
        assert transport._sock is None
    finally:
        srv2.close()

    # 3. After disconnect, reconnect to fresh socketpair succeeds
    srv3, cli3 = socket.socketpair()
    srv3.settimeout(2.0)
    cli3.settimeout(2.0)

    def _reply_empty() -> None:
        req = bytearray()
        while len(req) < BinaryProtocolCodec.IPC_MESSAGE_SIZE:
            chunk = srv3.recv(BinaryProtocolCodec.IPC_MESSAGE_SIZE - len(req))
            if not chunk:
                return
            req.extend(chunk)
        parsed = BinaryProtocolCodec.decode_ipc_message(bytes(req))
        empty = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.EVENT_EMPTY,
            payload_length=0,
            request_id=parsed.request_id,
            correlation_id="engine-poll",
            timestamp_utc_ns=time.time_ns(),
        )
        srv3.sendall(BinaryProtocolCodec.encode_ipc_message(empty))

    t3 = threading.Thread(target=_reply_empty, daemon=True)
    t3.start()
    try:
        transport._sock = cli3
        assert transport.poll_event() is None
    finally:
        transport.close()
        srv3.close()
        t3.join(timeout=1.0)


def test_win32_named_pipe_transport_disconnect_and_timeout_faults() -> None:
    import ctypes
    import pytest
    from sentinel.engine.integrations.windows.protocol import ProtocolValidationError
    from sentinel.engine.integrations.windows.transport import Win32NamedPipeTransport

    class _FakeKernel32:
        _sentinel_configured = True

        def __init__(self, *, wait_rc: int = 0, write_ok: int = 1, read_ok: int = 1, read_bytes: int = 0):
            self.wait_rc = wait_rc
            self.write_ok = write_ok
            self.read_ok = read_ok
            self.read_bytes = read_bytes
            self.closed = 0

        def CreateFileW(self, *_args):
            return 1234

        def GetLastError(self):
            return 0

        def SetNamedPipeHandleState(self, *_args):
            return 1

        def WriteFile(self, _h, _buf, nbytes, written_ptr, _ov):
            if self.write_ok:
                ctypes.cast(written_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = nbytes
                return 1
            return 0

        def WaitForSingleObject(self, _h, _ms):
            return self.wait_rc

        def ReadFile(self, _h, _buf, _nbytes, read_ptr, _ov):
            ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = self.read_bytes
            return self.read_ok

        def CloseHandle(self, _h):
            self.closed += 1
            return 1

    # Write failure -> DISCONNECTED & handle closed
    fk_write = _FakeKernel32(write_ok=0)
    tr_write = Win32NamedPipeTransport(kernel32=fk_write)
    with pytest.raises(ProtocolValidationError) as e_write:
        tr_write.poll_event()
    assert e_write.value.status_code == StatusCode.DISCONNECTED
    assert fk_write.closed == 1
    assert tr_write._handle is None

    # Wait timeout (WAIT_TIMEOUT = 258) -> TIMEOUT_FALLBACK & handle closed
    fk_to = _FakeKernel32(wait_rc=258)
    tr_to = Win32NamedPipeTransport(kernel32=fk_to)
    with pytest.raises(ProtocolValidationError) as e_to:
        tr_to.poll_event()
    assert e_to.value.status_code == StatusCode.TIMEOUT_FALLBACK
    assert fk_to.closed == 1
    assert tr_to._handle is None

    # Read EOF (0 bytes) -> DISCONNECTED & handle closed
    fk_eof = _FakeKernel32(read_ok=1, read_bytes=0)
    tr_eof = Win32NamedPipeTransport(kernel32=fk_eof)
    with pytest.raises(ProtocolValidationError) as e_eof:
        tr_eof.poll_event()
    assert e_eof.value.status_code == StatusCode.DISCONNECTED
    assert fk_eof.closed == 1
    assert tr_eof._handle is None

