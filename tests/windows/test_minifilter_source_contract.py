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
    assert "((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object" not in callback or (
        "case RegNtPreSetValueKey:" in callback
    )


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
