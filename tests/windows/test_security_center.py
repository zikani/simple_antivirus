"""Phase 0 tests for read-only Windows Security Center diagnostics and capability gating."""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import pytest

from sentinel.cli.main import build_parser, main as cli_main
from sentinel.engine.integrations.windows_security_center import (
    DEFAULT_PRODUCT_GUID,
    PRODUCT_STATE_ENABLED,
    RegistrationState,
    SecurityCenterError,
    WindowsIntegrationPolicy,
    WindowsSecurityCenterBridge,
    WindowsSecurityIntegration,
)


class _ReadOnlyFakeKey:
    def __init__(self, store: dict[str, dict[str, Any]], path: str) -> None:
        self._store = store
        self.path = path

    def __enter__(self) -> "_ReadOnlyFakeKey":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


class _ReadOnlyFakeWinreg(types.ModuleType):
    HKEY_LOCAL_MACHINE = 0x80000002

    def __init__(self, initial: dict[str, dict[str, Any]] | None = None) -> None:
        super().__init__("winreg")
        self.store: dict[str, dict[str, Any]] = initial or {}
        self.write_attempts = 0

    def OpenKey(self, root: int, path: str, reserved: int = 0, access: int = 0) -> _ReadOnlyFakeKey:
        if path not in self.store:
            raise FileNotFoundError(path)
        return _ReadOnlyFakeKey(self.store, path)

    def QueryValueEx(self, key: _ReadOnlyFakeKey, name: str) -> tuple[Any, int]:
        try:
            return key._store[key.path][name]
        except KeyError as exc:
            raise FileNotFoundError(name) from exc

    def CreateKeyEx(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover - must never run
        self.write_attempts += 1
        raise PermissionError("WinError 5: Access is denied")

    def SetValueEx(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover - must never run
        self.write_attempts += 1
        raise PermissionError("WinError 5: Access is denied")

    def DeleteKey(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover - must never run
        self.write_attempts += 1
        raise PermissionError("WinError 5: Access is denied")


def _diagnostic_runner(
    *,
    products: list[dict[str, Any]] | None = None,
    defender_rt: bool | None = True,
    defender_tp: bool | None = True,
    os_build: str = "10.0.22631.4169",
    executed_scripts: list[str] | None = None,
) -> Any:
    av = products if products is not None else []

    def runner(script: str) -> tuple[int, str, str]:
        if executed_scripts is not None:
            executed_scripts.append(script)
        assert "Set-MpPreference" not in script
        assert "New-CimInstance" not in script
        assert "Remove-CimInstance" not in script
        if "ConvertTo-Json" in script:
            payload = {
                "av": av,
                "spy": [],
                "defender": {
                    "RealTimeProtectionEnabled": defender_rt,
                    "IsTamperProtected": defender_tp,
                },
                "osBuild": os_build,
            }
            return 0, json.dumps(payload), ""
        return 0, "", ""

    return runner


def _sentinel_product(state: int = PRODUCT_STATE_ENABLED) -> dict[str, Any]:
    return {
        "displayName": "Sentinel Security Suite",
        "instanceGuid": DEFAULT_PRODUCT_GUID,
        "productState": state,
        "pathToSignedProductExe": "C:\\Program Files\\Sentinel\\Sentinel.exe",
        "pathToSignedReportingExe": "",
    }


def test_status_on_non_windows_reports_not_registered_and_unknown_defender(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    integration = WindowsSecurityIntegration(powershell_runner=_diagnostic_runner())
    status = integration.query_status()
    assert status.os_supported is False
    assert status.is_windows is False
    assert status.registration_supported is False
    assert status.registration_state == RegistrationState.NOT_REGISTERED.value
    assert status.defender_realtime_state == "unknown"
    assert status.primary_av_confirmed is False
    assert status.sentinel_is_default_av is False
    assert any("not Windows" in n for n in status.diagnostics)


def test_windows_without_mvi_reports_compatible_mode_and_never_disables_defender(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityIntegration, "is_elevated", staticmethod(lambda: True))
    monkeypatch.setitem(sys.modules, "winreg", _ReadOnlyFakeWinreg())

    scripts: list[str] = []
    integration = WindowsSecurityIntegration(
        powershell_runner=_diagnostic_runner(
            products=[_sentinel_product()],
            defender_rt=True,
            defender_tp=True,
            executed_scripts=scripts,
        )
    )
    status = integration.query_status()

    assert status.os_supported is True
    assert status.wmi_visible is True
    assert status.registration_supported is False
    assert status.registration_state == RegistrationState.REGISTERED_NOT_PRIMARY.value
    assert status.primary_av_confirmed is False
    assert status.sentinel_is_default_av is False
    assert status.defender_realtime_state == "enabled"
    assert status.defender_realtime_enabled is True
    assert status.defender_tamper_protected is True
    assert len(scripts) == 1
    assert any("running alongside Defender" in n for n in status.diagnostics)


def test_windows_not_visible_reports_not_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityIntegration, "is_elevated", staticmethod(lambda: False))
    fake_winreg = _ReadOnlyFakeWinreg()
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)

    integration = WindowsSecurityIntegration(powershell_runner=_diagnostic_runner(products=[]))
    status = integration.query_status()

    assert status.registration_state == RegistrationState.NOT_REGISTERED.value
    assert status.wmi_visible is False
    assert status.primary_av_confirmed is False
    assert fake_winreg.write_attempts == 0


def test_windows_query_failure_remains_unknown_and_never_claims_disabled_or_primary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityIntegration, "is_elevated", staticmethod(lambda: True))
    monkeypatch.setitem(sys.modules, "winreg", _ReadOnlyFakeWinreg())

    integration = WindowsSecurityIntegration(powershell_runner=lambda _s: (0, "{bad-json", ""))
    status = integration.query_status()

    assert status.registration_state == RegistrationState.UNKNOWN.value
    assert status.defender_realtime_state == "unknown"
    assert status.defender_realtime_enabled is None
    assert status.primary_av_confirmed is False
    assert status.sentinel_is_default_av is False
    assert any("Malformed" in n for n in status.diagnostics)


def test_degraded_protection_withholds_primary_confirmation_even_if_mvi_enrolled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityIntegration, "is_elevated", staticmethod(lambda: True))
    monkeypatch.setitem(sys.modules, "winreg", _ReadOnlyFakeWinreg())

    policy = WindowsIntegrationPolicy(mvi_enrolled=True, signing_verified=True)
    integration = WindowsSecurityIntegration(
        powershell_runner=_diagnostic_runner(
            products=[_sentinel_product()],
            defender_rt=False,
            os_build="10.0.26200.9818",
        ),
        policy=policy,
    )

    degraded = integration.query_status(
        sentinel_protection_state="degraded",
        definitions_current=False,
        realtime_pipeline_healthy=True,
    )
    assert degraded.registration_state == RegistrationState.PROTECTION_DEGRADED.value
    assert degraded.primary_av_confirmed is False

    confirmed = integration.query_status(
        sentinel_protection_state="active",
        definitions_current=True,
        realtime_pipeline_healthy=True,
    )
    assert confirmed.registration_state == RegistrationState.PRIMARY_CONFIRMED.value
    assert confirmed.primary_av_confirmed is True


def test_legacy_provider_key_without_wmi_does_not_claim_registration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityIntegration, "is_elevated", staticmethod(lambda: True))
    av_path = rf"SOFTWARE\Microsoft\Security Center\Provider\Av\{DEFAULT_PRODUCT_GUID}"
    fake_winreg = _ReadOnlyFakeWinreg({av_path: {"ProductName": ("Sentinel Security Suite", 1)}})
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)

    integration = WindowsSecurityIntegration(powershell_runner=_diagnostic_runner(products=[]))
    status = integration.query_status()
    assert status.provider_registered is True
    assert status.wmi_visible is False
    assert status.registration_state == RegistrationState.NOT_REGISTERED.value
    assert status.primary_av_confirmed is False
    assert any("does not confirm registration" in n for n in status.diagnostics)


def test_register_and_unregister_refuse_unsupported_writes_and_no_defender_disable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityIntegration, "is_elevated", staticmethod(lambda: True))
    fake_winreg = _ReadOnlyFakeWinreg()
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)

    bridge = WindowsSecurityCenterBridge(powershell_runner=_diagnostic_runner())
    assert not hasattr(bridge, "request_default_av")
    with pytest.raises(SecurityCenterError, match="MVI"):
        bridge.register()
    with pytest.raises(SecurityCenterError, match="removed"):
        bridge.unregister()
    assert fake_winreg.write_attempts == 0


def test_policy_gates_wesp_build_baseline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    policy = WindowsIntegrationPolicy(mvi_enrolled=False, signing_verified=False)
    caps_old = policy.evaluate(os_supported=True, os_build="10.0.22631.4169")
    assert caps_old.wesp_eligible is False
    assert caps_old.registration_supported is False
    assert caps_old.mode == "compatible_alongside_defender"

    caps_wesp = policy.evaluate(os_supported=True, os_build="10.0.26200.9818")
    assert caps_wesp.wesp_eligible is True
    assert caps_wesp.registration_supported is False


def test_cli_windows_and_protection_commands_match_phase0_contract(
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser = build_parser()
    # Unsupported register / unregister / default subcommands must be rejected.
    with pytest.raises(SystemExit):
        parser.parse_args(["windows", "default"])
    with pytest.raises(SystemExit):
        parser.parse_args(["windows", "register"])
    with pytest.raises(SystemExit):
        parser.parse_args(["windows", "unregister"])

    assert cli_main(["windows", "status", "--json"]) == 0
    status_payload = json.loads(capsys.readouterr().out)
    assert "registration_state" in status_payload
    assert "primary_av_confirmed" in status_payload
    assert "defender_realtime_state" in status_payload

    assert cli_main(["windows", "capabilities", "--json"]) == 0
    caps_payload = json.loads(capsys.readouterr().out)
    assert caps_payload["registration_supported"] is False
    assert caps_payload["mode"] == "compatible_alongside_defender"

    assert cli_main(["protection", "health", "--json"]) == 0
    prot_payload = json.loads(capsys.readouterr().out)
    assert "health" in prot_payload
    assert "self_defense" in prot_payload
