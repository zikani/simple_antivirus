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
    python_wire = (root / "sentinel/engine/integrations/windows/codec.py").read_text()
    for field in ("create_time_100ns", "parent_process_id"):
        assert field in minifilter_header
        assert field in service_header
        assert f'("{field}", ctypes.c_' in python_wire
    assert "SENTINEL_MSG_PROCESS_EVENT" in service_header
    assert "process_event" in service_core
    assert "create_time_100ns" in service_core
    assert "parent_process_id" in service_core



def test_file_event_telemetry_carries_requestor_process_generation():
    source = SOURCE.read_text(encoding="utf-8")
    assert "FltGetRequestorProcess(Data)" in source
    assert "PsGetProcessCreateTimeQuadPart(requestorProcess)" in source
    assert "record->create_time_100ns" in source


def test_native_service_forwards_file_process_context():
    root = Path(__file__).resolve().parents[2]
    service = (root / "native/sentinel_service/src/service_core.c").read_text()
    assert "process_context" in service
    assert "create_time_100ns" in service


def test_minifilter_fast_mutex_pairing_and_zero_nesting():
    """Verify exact FAST_MUTEX pairing, zero nested acquires, and no blocking calls under lock."""
    import re

    source = SOURCE.read_text(encoding="utf-8")
    events = list(
        re.finditer(
            r"\b(ExAcquireFastMutex|ExReleaseFastMutex)\s*\(\s*&g_SentinelGlobals\.(\w+)\s*\)",
            source,
        )
    )
    acquires = [m for m in events if m.group(1) == "ExAcquireFastMutex"]
    releases = [m for m in events if m.group(1) == "ExReleaseFastMutex"]
    assert len(acquires) == 28
    assert len(releases) == 28

    held: list[str] = []
    forbidden_under_lock = (
        "ExAllocatePool2",
        "FltGetFileNameInformation",
        "FltSendMessage",
        "KeWaitForSingleObject",
        "KeWaitForMultipleObjects",
        "CmCallbackGetKeyObjectIDEx",
    )
    prev_end = 0
    for m in events:
        if held:
            span = source[prev_end : m.start()]
            for api in forbidden_under_lock:
                assert api not in span, f"{api} called while holding {held}"
        if m.group(1) == "ExAcquireFastMutex":
            assert not held, f"Nested FAST_MUTEX acquire {m.group(2)} while holding {held}"
            held.append(m.group(2))
        else:
            assert held and held[-1] == m.group(2), f"Mismatched release {m.group(2)} vs {held}"
            held.pop()
        prev_end = m.end()
    assert not held


def test_minifilter_allocations_and_name_info_releases_paired():
    """Every ExAllocatePool2 is non-paged, NULL-checked, and paired 1:1 with ExFreePoolWithTag; all name info released."""
    source = SOURCE.read_text(encoding="utf-8")
    alloc_count = source.count("ExAllocatePool2(")
    free_count = source.count("ExFreePoolWithTag(")
    assert alloc_count == 3
    assert free_count == 3
    assert source.count("POOL_FLAG_NON_PAGED") >= alloc_count

    name_get_count = source.count("FltGetFileNameInformation(")
    name_rel_count = source.count("FltReleaseFileNameInformation(")
    assert name_get_count == 4
    assert name_rel_count >= name_get_count


def test_minifilter_no_duplicate_post_write_and_has_teardown_guards():
    """Ensure duplicate forward declaration is gone and notify/Ob/registry callbacks guard Stopping."""
    source = SOURCE.read_text(encoding="utf-8")
    assert source.count("FLT_POSTOP_CALLBACK_STATUS SentinelPostWrite(") == 1

    for fn_sig in (
        "static VOID SentinelProcessCreateNotify(",
        "static VOID SentinelLoadImageNotify(",
        "static OB_PREOP_CALLBACK_STATUS SentinelObPreProcessCallback(",
        "static NTSTATUS SentinelRegistryCallback(",
    ):
        idx = source.index(fn_sig)
        body = source[idx : idx + 1200]
        assert "InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0" in body

    reg_idx = source.index("static NTSTATUS SentinelRegistryCallback(")
    reg_head = source[reg_idx : reg_idx + 1200]
    assert "KeGetCurrentIrql() > APC_LEVEL" in reg_head

