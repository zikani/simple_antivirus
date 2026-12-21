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
<<<<<<< HEAD
    assert msg_schema["properties"]["protocol_version"]["const"] == PROTOCOL_VERSION
=======
    assert msg_schema["properties"]["protocol_version"]["const"] == 2
>>>>>>> a32b8baea47474d91d9a4a947bf06758d5cb1c9c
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

    import xml.etree.ElementTree as ET

    vcxproj_path = ROOT / "native/sentinel_minifilter/sentinel_minifilter.vcxproj"
    assert vcxproj_path.exists()
    root = ET.fromstring(vcxproj_path.read_text(encoding="utf-8"))
    xml_text = vcxproj_path.read_text(encoding="utf-8")
    assert "WindowsKernelModeDriver10.0" in xml_text
    assert "fltMgr.lib" in xml_text
    assert "<TreatWarningAsError>true</TreatWarningAsError>" in xml_text
    assert "src\\minifilter.c" in xml_text
    assert "<ControlFlowGuard>Guard</ControlFlowGuard>" in xml_text
    assert root.tag.endswith("Project")

    for inf_marker in ("PnpLockdown = 1", 'Class       = "AntiVirus"', 'LoadOrderGroup   = "FSFilter Anti-Virus"'):
        assert inf_marker in inf_template

    packages_cfg = ROOT / "native/sentinel_minifilter/packages.config"
    assert packages_cfg.exists()
    pkg_xml = ET.fromstring(packages_cfg.read_text(encoding="utf-8"))
    pkg_ids = {el.attrib.get("id") for el in pkg_xml.findall("package")}
    assert "Microsoft.Windows.WDK.x64" in pkg_ids
    assert "Microsoft.Windows.SDK.CPP.x64" in pkg_ids

    mf_src = (ROOT / "native/sentinel_minifilter/src/minifilter.c").read_text(encoding="utf-8")
    assert "PsCreateSystemThread" in mf_src
    assert "SentinelTelemetryWorkerThread" in mf_src
    assert "PortLock" in mf_src
    assert "ActiveSends" in mf_src
    assert "SentinelMfConnectContext" in mf_src
    # FltSendMessage must run on the dedicated kernel worker thread, never inside IRP metadata capture
    record_fn_section = mf_src.split("SentinelRecordMetadataEvent", 1)[1].split(
        "SentinelTelemetryWorkerThread", 1
    )[0]
    assert "FltSendMessage" not in record_fn_section

    svc_main_src = (ROOT / "native/sentinel_service/src/win_service_main.c").read_text(
        encoding="utf-8"
    )
    for required_call in (
        "ConnectNamedPipe",
        "ImpersonateNamedPipeClient",
        "CheckTokenMembership",
        "TokenImpersonationLevel",
        "SENTINEL_MAX_PIPE_INSTANCES",
        "SERVICE_ACCEPT_PRESHUTDOWN",
        "SentinelFilterConnectContext",
        "FilterConnectCommunicationPort",
        "FilterGetMessage",
        "sentinel_svc_ingest_driver_record",
    ):
        assert required_call in svc_main_src


def test_binary_protocol_codec_roundtrip() -> None:
    from sentinel.engine.integrations.windows_service import BinaryProtocolCodec

    msg = ProtocolValidator.validate_message(_make_sample_message())
    raw = BinaryProtocolCodec.encode_ipc_message(msg)
    assert len(raw) == BinaryProtocolCodec.IPC_MESSAGE_SIZE
    decoded = BinaryProtocolCodec.decode_ipc_message(raw)
    assert decoded.request_id == msg.request_id
    assert decoded.file_identity == msg.file_identity

    drv = BinaryProtocolCodec.pack_driver_record(r"C:\Temp\sample.exe", file_size_bytes=512)
    assert len(drv) == BinaryProtocolCodec.DRIVER_RECORD_SIZE


def test_win32_named_pipe_transport_64bit_signatures_and_recovery() -> None:
    import ctypes
    from sentinel.engine.integrations.windows_service import (
        BinaryProtocolCodec,
        Win32NamedPipeTransport,
    )

    class _FakeFunc:
        def __init__(self, impl):
            self.argtypes = None
            self.restype = None
            self._impl = impl

        def __call__(self, *args):
            return self._impl(*args)

    high_64bit_handle = 0x1_0000_0008
    reply_msg = ProtocolValidator.validate_message(
        _make_sample_message(message_type=MessageType.ACK.value, payload={})
    )
    reply_bytes = BinaryProtocolCodec.encode_ipc_message(reply_msg)

    class _FakeKernel32:
        def __init__(self) -> None:
            self.closed_handles: list[int] = []
            self.connect_calls = 0
            self.fail_next_write = False
            self.fail_next_read = False
            self.written_frames: list[bytes] = []

            self.CreateFileW = _FakeFunc(self._create_file_w)
            self.SetNamedPipeHandleState = _FakeFunc(self._set_pipe_state)
            self.WriteFile = _FakeFunc(self._write_file)
            self.ReadFile = _FakeFunc(self._read_file)
            self.CloseHandle = _FakeFunc(self._close_handle)

        def _create_file_w(self, name, access, share, sec, disp, flags, tmpl):
            self.connect_calls += 1
            assert name == r"\\.\pipe\SentinelCoreIPC"
            assert flags == (
                Win32NamedPipeTransport._SECURITY_SQOS_PRESENT
                | Win32NamedPipeTransport._SECURITY_IDENTIFICATION
            )
            return high_64bit_handle

        def _set_pipe_state(self, handle, mode_ptr, max_coll, collect_timeout):
            assert handle == high_64bit_handle
            return 1

        def _write_file(self, handle, buf, size, written_ptr, overlapped):
            assert handle == high_64bit_handle
            if self.fail_next_write:
                return 0
            self.written_frames.append(bytes((ctypes.c_uint8 * size).from_address(ctypes.addressof(buf))))
            ctypes.cast(written_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = size
            return 1

        def _read_file(self, handle, buf_ref, size, read_ptr, overlapped):
            assert handle == high_64bit_handle
            if self.fail_next_read:
                return 0
            dst_addr = ctypes.addressof(buf_ref._obj) if hasattr(buf_ref, "_obj") else ctypes.cast(buf_ref, ctypes.c_void_p).value
            chunk = reply_bytes[:size]
            ctypes.memmove(dst_addr, chunk, len(chunk))
            ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_uint32))[0] = len(chunk)
            return 1

        def _close_handle(self, handle):
            self.closed_handles.append(handle)
            return 1

    fake = _FakeKernel32()
    transport = Win32NamedPipeTransport(kernel32=fake)

    assert fake.CreateFileW.restype is ctypes.c_void_p
    assert fake.CreateFileW.argtypes == [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    assert fake.WriteFile.restype is ctypes.c_int32
    assert fake.ReadFile.restype is ctypes.c_int32
    assert fake.CloseHandle.restype is ctypes.c_int32
    assert fake.SetNamedPipeHandleState.restype is ctypes.c_int32

    assert transport.connect() is True
    assert transport._handle == high_64bit_handle

    req = ProtocolValidator.validate_message(_make_sample_message())
    assert transport.submit_message(req) == StatusCode.OK
    assert len(fake.written_frames) == 1

    # Write failure closes handle and forces clean reconnect on next call
    fake.fail_next_write = True
    with pytest.raises(ProtocolValidationError) as exc_write:
        transport.submit_message(req)
    assert exc_write.value.status_code == StatusCode.DISCONNECTED
    assert fake.closed_handles == [high_64bit_handle]

    fake.fail_next_write = False
    assert transport.submit_message(req) == StatusCode.OK
    assert fake.connect_calls == 2

    # Read failure closes handle cleanly as well
    fake.fail_next_read = True
    with pytest.raises(ProtocolValidationError) as exc_read:
        transport.submit_message(req)
    assert exc_read.value.status_code == StatusCode.DISCONNECTED
    assert fake.closed_handles == [high_64bit_handle, high_64bit_handle]

    transport.close()


def test_protocol_validator_rejects_malformed_and_oversized_messages() -> None:
    valid = ProtocolValidator.validate_message(_make_sample_message())
<<<<<<< HEAD
    assert valid.protocol_version == PROTOCOL_VERSION
=======
    assert valid.protocol_version == 2
>>>>>>> a32b8baea47474d91d9a4a947bf06758d5cb1c9c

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

    assert bridge.submit_message(_make_sample_message()) == StatusCode.DISCONNECTED

    bridge.start()
    assert (
        bridge.submit_message(_make_sample_message(), client_authorized=False)
        == StatusCode.UNAUTHORIZED_CLIENT
    )

    for idx in range(4):
        assert (
            bridge.submit_message(_make_sample_message(request_id=f"req-{idx}")) == StatusCode.OK
        )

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

    stale_snap = PolicySnapshot(policy_version=1, mode=PolicyMode.TELEMETRY_ONLY).signed()
    assert bridge.apply_policy(stale_snap) == StatusCode.POLICY_REJECTED

    bad_deadline = PolicySnapshot(
        policy_version=3,
        mode=PolicyMode.CONTROLLED_ENFORCE,
        decision_deadline_ms=999,
    ).signed()
    assert bridge.apply_policy(bad_deadline) == StatusCode.POLICY_REJECTED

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

    audit_engine = WindowsPolicyEngine(audit_snap)
    action, would_block = audit_engine.evaluate_verdict(ident, Verdict.MALICIOUS)
    assert action == EventAction.AUDIT_LOG
    assert would_block is True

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
    import gc
    import sys

    if sys.platform == "win32":
        cmake = shutil.which("cmake")
        ctest = shutil.which("ctest")
        if cmake is None or ctest is None:
            pytest.skip("cmake/ctest not installed in Windows test environment")

        gc.collect()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for name, src_dir in (
                ("svc", ROOT / "native/sentinel_service"),
                ("mf", ROOT / "native/sentinel_minifilter"),
            ):
                build_dir = tmp_dir / f"build_{name}"
                subprocess.run([cmake, "-S", str(src_dir), "-B", str(build_dir)], check=True)
                subprocess.run(
                    [cmake, "--build", str(build_dir), "--config", "Release"], check=True
                )
                subprocess.run(
                    [ctest, "--test-dir", str(build_dir), "--output-on-failure", "-C", "Release"],
                    check=True,
                )
        return

    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc not installed in test environment")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        svc_bin = tmp_dir / "test_service_protocol"
        svc_daemon = tmp_dir / "SentinelService"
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
                f"-I{ROOT / 'native/sentinel_wfp/include'}",
                str(ROOT / "native/sentinel_service/src/protocol_validator.c"),
                str(ROOT / "native/sentinel_service/src/service_core.c"),
                str(ROOT / "native/sentinel_service/src/wfp_ioctl_client.c"),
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
                f"-I{ROOT / 'native/sentinel_service/include'}",
                f"-I{ROOT / 'native/sentinel_wfp/include'}",
                str(ROOT / "native/sentinel_service/src/protocol_validator.c"),
                str(ROOT / "native/sentinel_service/src/service_core.c"),
                str(ROOT / "native/sentinel_service/src/wfp_ioctl_client.c"),
                str(ROOT / "native/sentinel_service/src/win_service_main.c"),
                "-o",
                str(svc_daemon),
            ],
            check=True,
        )
        subprocess.run([str(svc_daemon)], check=True)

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


def test_process_event_binary_roundtrip_and_driver_wire_metadata() -> None:
    import json
    from sentinel.engine.integrations.windows_service import (
        BinaryProtocolCodec,
        CBinaryDriverRecordWire,
    )

    payload = {
        "process_event": "create",
        "process_id": 4242,
        "create_time_100ns": 133700000000000000,
        "parent_process_id": 1000,
        "image_path": r"C:\\Windows\\System32\\notepad.exe",
        "timestamp_utc_ns": 1732800000000000000,
    }
    encoded_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    message = ProtocolValidator.validate_message({
        "protocol_version": PROTOCOL_VERSION,
        "message_type": MessageType.PROCESS_EVENT.value,
        "payload_length": len(encoded_payload),
        "request_id": "proc-req-1",
        "correlation_id": "proc-pid-4242-1",
        "timestamp_utc_ns": 1732800000000000000,
        "flags": 0,
        "status_code": StatusCode.OK.value,
        "payload": payload,
    })
    raw = BinaryProtocolCodec.encode_ipc_message(message)
    decoded = BinaryProtocolCodec.decode_ipc_message(raw)
    assert decoded.message_type == MessageType.PROCESS_EVENT
    assert decoded.file_identity is None
    assert decoded.payload["create_time_100ns"] == 133700000000000000
    assert decoded.payload["parent_process_id"] == 1000
    assert decoded.payload["image_path"].endswith("notepad.exe")

    raw_driver_record = BinaryProtocolCodec.pack_driver_record(
        r"C:\\Windows\\System32\\notepad.exe",
        operation=5,
        process_id=4242,
        create_time_100ns=133700000000000000,
        parent_process_id=1000,
    )
    driver_record = CBinaryDriverRecordWire.from_buffer_copy(raw_driver_record)
    assert driver_record.process_id == 4242
    assert driver_record.create_time_100ns == 133700000000000000
    assert driver_record.parent_process_id == 1000
