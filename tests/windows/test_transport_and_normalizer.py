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
