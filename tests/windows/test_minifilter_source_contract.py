"""Static regression checks for the WDK-only minifilter registration paths.

These checks run on non-Windows CI. They complement, but do not replace, a real
WDK build and isolated Windows VM/Driver Verifier testing.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "native" / "sentinel_minifilter" / "src" / "minifilter.c"


def test_registry_callback_uses_operation_specific_information_structures():
    source = SOURCE.read_text(encoding="utf-8")
    start = source.index("static NTSTATUS SentinelRegistryCallback(")
    end = source.index("VOID SentinelTelemetryWorkerThread(", start)
    callback = source[start:end]

    expected = {
        "RegNtPreSetValueKey": "PREG_SET_VALUE_KEY_INFORMATION",
        "RegNtPreDeleteKey": "PREG_DELETE_KEY_INFORMATION",
        "RegNtPreRenameKey": "PREG_RENAME_KEY_INFORMATION",
        "RegNtPreSetKeySecurity": "PREG_SET_KEY_SECURITY_INFORMATION",
    }
    for notify_class, information_type in expected.items():
        assert f"case {notify_class}:" in callback
        assert f"(({information_type})Argument2)->Object" in callback

    # The former bug treated every notification payload as a set-value payload.
    assert callback.count("((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object") == 1


def test_ob_callback_registration_failure_is_not_discarded():
    source = SOURCE.read_text(encoding="utf-8")
    assert "status = ObRegisterCallbacks(" in source
    assert "if (!NT_SUCCESS(status))" in source
    assert "ObRegisterCallbacks failed" in source
    assert "process-handle protection is unavailable" in source


def test_optional_process_image_and_registry_registration_failures_are_reported():
    source = SOURCE.read_text(encoding="utf-8")
    assert "process notification registration failed" in source
    assert "image notification registration failed" in source
    assert "registry callback registration failed" in source



def test_process_lifecycle_telemetry_is_emitted_with_generation_identity():
    source = SOURCE.read_text(encoding="utf-8")
    assert "SENTINEL_MF_OP_PROCESS_EXIT" in source
    assert "PsGetProcessCreateTimeQuadPart(Process)" in source
    assert "PsLookupProcessByProcessId(ProcessId, &process)" in source
    assert "CreateInfo->ParentProcessId" in source
    assert "createTime," in source


def test_process_lifecycle_wire_contract_matches_service_and_python():
    root = Path(__file__).resolve().parents[2]
    minifilter_header = (root / "native/sentinel_minifilter/include/minifilter_protocol.h").read_text()
    service_header = (root / "native/sentinel_service/include/sentinel_protocol.h").read_text()
    service_core = (root / "native/sentinel_service/src/service_core.c").read_text()
    python_wire = (root / "sentinel/engine/integrations/windows_service.py").read_text()
    for field in ("create_time_100ns", "parent_process_id"):
        assert field in minifilter_header
        assert field in service_header
        assert f'("{field}", ctypes.c_' in python_wire
    assert "SENTINEL_MSG_PROCESS_EVENT" in service_header
    assert '"process_event"' in service_core
    assert '"create_time_100ns"' in service_core
    assert '"parent_process_id"' in service_core



def test_file_event_telemetry_carries_requestor_process_generation():
    source = SOURCE.read_text(encoding="utf-8")
    assert "FltGetRequestorProcess(Data)" in source
    assert "PsGetProcessCreateTimeQuadPart(requestorProcess)" in source
    assert "record->create_time_100ns" in source


def test_native_service_forwards_file_process_context():
    root = Path(__file__).resolve().parents[2]
    service = (root / "native/sentinel_service/src/service_core.c").read_text()
    assert '"process_context"' in service
    assert '"create_time_100ns"' in service
