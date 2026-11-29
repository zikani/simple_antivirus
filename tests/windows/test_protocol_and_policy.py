"""Tests for IPC protocol schemas, framing, service bridge security, policy engine, and native C contracts."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from sentinel.engine.integrations.windows_events import EventAction, WindowsPolicyEngine
from sentinel.engine.integrations.windows_service import (
    MAX_PAYLOAD_BYTES,
    PROTOCOL_VERSION,
    DriverMessage,
    FileIdentity,
    MessageType,
    PolicyMode,
    PolicySnapshot,
    ProtocolValidationError,
    ProtocolValidator,
    StatusCode,
    TimeoutFallback,
    WindowsServiceBridge,
)
from sentinel.engine.models import Verdict

ROOT = Path(__file__).resolve().parents[2]


def _make_sample_message(**overrides) -> dict:
    base = {
        "protocol_version": PROTOCOL_VERSION,
        "message_type": MessageType.FILE_EVENT.value,
        "payload_length": 0,
        "request_id": "req-100",
        "correlation_id": "corr-100",
        "timestamp_utc_ns": 1732800000000000000,
        "flags": 0x02,
        "status_code": StatusCode.OK.value,
        "file_identity": {
            "path": r"C:\Users\Public\sample.bin",
            "volume_serial": 12345,
            "file_id": "000000000000abcd",
            "size_bytes": 128,
            "mtime_ns": 1732800000000000000,
            "is_reparse_point": False,
            "is_ads": False,
        },
        "payload": {},
    }
    base.update(overrides)
    return base


def test_protocol_schemas_and_kernel_docs_present() -> None:
    msg_schema = json.loads((ROOT / "protocol/driver_messages.schema.json").read_text(encoding="utf-8"))
    pol_schema = json.loads((ROOT / "protocol/policy.schema.json").read_text(encoding="utf-8"))
    assert msg_schema["properties"]["protocol_version"]["const"] == 1
    assert pol_schema["properties"]["enforce_known_malicious_only"]["const"] is True

    expected_docs = [
        "THREAT_MODEL.md",
        "DRIVER_REQUIREMENTS.md",
        "DEVELOPMENT_ENVIRONMENT.md",
        "IPC_PROTOCOL.md",
        "TESTING.md",
        "INSTALLATION.md",
        "RECOVERY.md",
    ]
    for name in expected_docs:
        doc_path = ROOT / "docs/kernel" / name
        assert doc_path.exists() and doc_path.stat().st_size > 200, f"Missing or tiny doc: {name}"

    inf_template = (ROOT / "native/sentinel_minifilter/package/sentinel_minifilter.inf.in").read_text(
        encoding="utf-8"
    )
    assert "TBD_MICROSOFT_ASSIGNED_ALTITUDE" in inf_template


def test_protocol_validator_rejects_malformed_and_oversized_messages() -> None:
    valid = ProtocolValidator.validate_message(_make_sample_message())
    assert valid.protocol_version == 1

    with pytest.raises(ProtocolValidationError) as exc_ver:
        ProtocolValidator.validate_message(_make_sample_message(protocol_version=99))
    assert exc_ver.value.status_code == StatusCode.INVALID_VERSION

    with pytest.raises(ProtocolValidationError) as exc_len:
        ProtocolValidator.validate_message(
            _make_sample_message(payload_length=MAX_PAYLOAD_BYTES + 1)
        )
    assert exc_len.value.status_code == StatusCode.INVALID_LENGTH

    with pytest.raises(ProtocolValidationError) as exc_type:
        ProtocolValidator.validate_message(_make_sample_message(message_type="bogus_type"))
    assert exc_type.value.status_code == StatusCode.INVALID_TYPE

    with pytest.raises(ProtocolValidationError) as exc_id:
        ProtocolValidator.validate_message(_make_sample_message(request_id="bad id with spaces!"))
    assert exc_id.value.status_code == StatusCode.MALFORMED_PAYLOAD

    raw_no_identity = _make_sample_message()
    del raw_no_identity["file_identity"]
    with pytest.raises(ProtocolValidationError):
        ProtocolValidator.validate_message(raw_no_identity)


def test_frame_roundtrip_and_truncation_rejection() -> None:
    msg = ProtocolValidator.validate_message(_make_sample_message())
    frame = ProtocolValidator.encode_frame(msg)
    decoded = ProtocolValidator.decode_frame(frame)
    assert decoded.request_id == msg.request_id
    assert decoded.file_identity == msg.file_identity

    with pytest.raises(ProtocolValidationError) as exc_trunc:
        ProtocolValidator.decode_frame(frame[:-3])
    assert exc_trunc.value.status_code == StatusCode.INVALID_LENGTH


def test_service_bridge_auth_overflow_disconnect_and_restart() -> None:
    bridge = WindowsServiceBridge(queue_capacity=4)

    # Disconnected while stopped
    assert bridge.submit_message(_make_sample_message()) == StatusCode.DISCONNECTED

    bridge.start()
    # Unauthorized client rejected and counted
    assert (
        bridge.submit_message(_make_sample_message(), client_authorized=False)
        == StatusCode.UNAUTHORIZED_CLIENT
    )

    # Fill queue capacity
    for idx in range(4):
        assert (
            bridge.submit_message(_make_sample_message(request_id=f"req-{idx}")) == StatusCode.OK
        )

    # Overflow drops counted explicitly
    assert (
        bridge.submit_message(_make_sample_message(request_id="req-overflow"))
        == StatusCode.QUEUE_OVERFLOW
    )

    bridge.set_driver_connected(True)
    bridge.set_driver_connected(False)
    bridge.set_engine_connected(True)
    bridge.set_engine_connected(False)

    health = bridge.get_health()
    assert health.service_running is True
    assert health.queue_depth == 4
    assert health.overflow_drops == 1
    assert health.rejected_messages == 1
    assert health.disconnect_count == 2

    assert bridge.pop_event() is not None
    bridge.restart()
    assert bridge.get_health().service_running is True


def test_policy_snapshot_anti_rollback_bounds_and_modes() -> None:
    bridge = WindowsServiceBridge()
    bridge.start()

    audit_snap = PolicySnapshot(
        policy_version=2,
        mode=PolicyMode.AUDIT_ONLY,
        decision_deadline_ms=100,
        timeout_fallback=TimeoutFallback.AUDIT_AND_QUEUE,
    ).signed()
    assert bridge.apply_policy(audit_snap) == StatusCode.OK

    # Anti-rollback rejection
    stale_snap = PolicySnapshot(policy_version=1, mode=PolicyMode.TELEMETRY_ONLY).signed()
    assert bridge.apply_policy(stale_snap) == StatusCode.POLICY_REJECTED

    # Excessive deadline rejection
    bad_deadline = PolicySnapshot(
        policy_version=3,
        mode=PolicyMode.CONTROLLED_ENFORCE,
        decision_deadline_ms=999,
    ).signed()
    assert bridge.apply_policy(bad_deadline) == StatusCode.POLICY_REJECTED

    # Tampered signature rejection
    tampered = audit_snap.to_dict()
    tampered["policy_version"] = 5
    assert bridge.apply_policy(tampered) == StatusCode.POLICY_REJECTED

    ident = FileIdentity(
        path=r"C:\Temp\sample.exe",
        volume_serial=1,
        file_id="0001",
        size_bytes=100,
        mtime_ns=100,
    )

    # Audit-only mode logs malicious verdict without denying
    audit_engine = WindowsPolicyEngine(audit_snap)
    action, would_block = audit_engine.evaluate_verdict(ident, Verdict.MALICIOUS)
    assert action == EventAction.AUDIT_LOG
    assert would_block is True

    # Controlled enforce mode denies strictly MALICIOUS, never SUSPICIOUS or TEST_ARTIFACT or CLEAN
    enforce_snap = PolicySnapshot(
        policy_version=3,
        mode=PolicyMode.CONTROLLED_ENFORCE,
        decision_deadline_ms=80,
    ).signed()
    enforce_engine = WindowsPolicyEngine(enforce_snap)
    assert enforce_engine.evaluate_verdict(ident, Verdict.MALICIOUS) == (EventAction.DENY, False)
    assert enforce_engine.evaluate_verdict(ident, Verdict.SUSPICIOUS) == (
        EventAction.REQUEST_ANALYSIS,
        False,
    )
    assert enforce_engine.evaluate_verdict(ident, Verdict.TEST_ARTIFACT) == (
        EventAction.ALLOW,
        False,
    )
    assert enforce_engine.evaluate_verdict(ident, Verdict.CLEAN) == (EventAction.ALLOW, False)


def test_native_c_service_and_minifilter_contract_suite_compiles_and_passes() -> None:
    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc not installed in test environment")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        svc_bin = tmp_dir / "test_service_protocol"
        mf_bin = tmp_dir / "test_minifilter_contract"

        subprocess.run(
            [
                gcc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                f"-I{ROOT / 'native/sentinel_service/include'}",
                str(ROOT / "native/sentinel_service/src/protocol_validator.c"),
                str(ROOT / "native/sentinel_service/src/service_core.c"),
                str(ROOT / "native/sentinel_service/tests/test_service_protocol.c"),
                "-o",
                str(svc_bin),
            ],
            check=True,
        )
        subprocess.run([str(svc_bin)], check=True)

        subprocess.run(
            [
                gcc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                f"-I{ROOT / 'native/sentinel_minifilter/include'}",
                str(ROOT / "native/sentinel_minifilter/src/minifilter.c"),
                str(ROOT / "native/sentinel_minifilter/tests/test_minifilter_contract.c"),
                "-o",
                str(mf_bin),
            ],
            check=True,
        )
        subprocess.run([str(mf_bin)], check=True)
