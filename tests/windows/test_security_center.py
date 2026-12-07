"""Tests for Windows Security Center (WSC) AV product registration bridge."""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import pytest

from sentinel.engine.integrations.windows_security_center import (
    DEFAULT_PRODUCT_GUID,
    PRODUCT_STATE_DISABLED,
    PRODUCT_STATE_ENABLED,
    SecurityCenterError,
    WindowsSecurityCenterBridge,
)


class _FakeKey:
    def __init__(self, store: dict[str, dict[str, Any]], path: str) -> None:
        self._store = store
        self.path = path

    def __enter__(self) -> "_FakeKey":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


class _FakeWinreg(types.ModuleType):
    HKEY_LOCAL_MACHINE = 0x80000002
    REG_SZ = 1
    REG_DWORD = 4
    KEY_SET_VALUE = 0x0002

    def __init__(self) -> None:
        super().__init__("winreg")
        self.store: dict[str, dict[str, Any]] = {}

    def CreateKeyEx(self, root: int, path: str, reserved: int = 0, access: int = 0) -> _FakeKey:
        self.store.setdefault(path, {})
        return _FakeKey(self.store, path)

    def OpenKey(self, root: int, path: str, reserved: int = 0, access: int = 0) -> _FakeKey:
        if path not in self.store:
            raise FileNotFoundError(path)
        return _FakeKey(self.store, path)

    def SetValueEx(self, key: _FakeKey, name: str, reserved: int, reg_type: int, value: Any) -> None:
        key._store[key.path][name] = (value, reg_type)

    def QueryValueEx(self, key: _FakeKey, name: str) -> tuple[Any, int]:
        try:
            return key._store[key.path][name]
        except KeyError as exc:
            raise FileNotFoundError(name) from exc

    def DeleteKey(self, root: int, path: str) -> None:
        if path not in self.store:
            raise FileNotFoundError(path)
        del self.store[path]


def _install_fake_winreg(monkeypatch: pytest.MonkeyPatch) -> _FakeWinreg:
    fake = _FakeWinreg()
    monkeypatch.setitem(sys.modules, "winreg", fake)
    return fake


def _wmi_runner(
    *,
    products: list[dict[str, Any]] | None = None,
    defender_rt: bool | None = True,
    defender_tp: bool | None = True,
    disable_result: str = "FAILED:tamper protection",
) -> Any:
    av = products if products is not None else []

    def runner(script: str) -> tuple[int, str, str]:
        if "ConvertTo-Json" in script:
            payload = {
                "av": av,
                "spy": [],
                "defender": {
                    "RealTimeProtectionEnabled": defender_rt,
                    "IsTamperProtected": defender_tp,
                },
            }
            return 0, json.dumps(payload), ""
        if "New-CimInstance" in script:
            return 0, "CREATED", ""
        if "Remove-CimInstance" in script:
            return 0, "DONE", ""
        if "Set-MpPreference" in script:
            if disable_result == "DISABLED":
                return 0, "DISABLED", ""
            return 1, f"FAILED:{disable_result}", ""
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


def _bridge(runner: Any, **kwargs: Any) -> WindowsSecurityCenterBridge:
    return WindowsSecurityCenterBridge(
        install_dir=kwargs.pop("install_dir", None),
        powershell_runner=runner,
        **kwargs,
    )


def test_status_on_non_windows_reports_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    bridge = WindowsSecurityCenterBridge(powershell_runner=_wmi_runner())
    status = bridge.query_status()
    assert status.is_windows is False
    assert status.provider_registered is False
    assert status.wmi_visible is False
    assert status.sentinel_is_default_av is False
    assert any("not Windows" in n for n in status.notes)


def test_wmi_query_parses_products_and_defender_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    bridge = _bridge(_wmi_runner(products=[_sentinel_product()]))
    status = bridge.query_status()
    assert status.wmi_visible is True
    assert status.sentinel_is_default_av is True
    assert status.defender_realtime_enabled is True
    assert status.defender_tamper_protected is True
    assert len(status.products) == 1
    assert status.products[0].enabled is True
    assert any("Defender realtime" in n for n in status.notes)


def test_register_writes_provider_keys_and_reports_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    fake = _install_fake_winreg(monkeypatch)
    bridge = _bridge(
        _wmi_runner(products=[_sentinel_product()]),
        install_dir=None,
    )

    status = bridge.register(enabled=True)

    av_path = (
        r"SOFTWARE\Microsoft\Security Center\Provider\Av"
        + "\\" + DEFAULT_PRODUCT_GUID
    )
    spy_path = (
        r"SOFTWARE\Microsoft\Security Center\Provider\Spyware"
        + "\\" + DEFAULT_PRODUCT_GUID
    )
    assert av_path in fake.store
    assert spy_path in fake.store
    name_val, _ = fake.store[av_path]["ProductName"]
    state_val, reg_type = fake.store[av_path]["ProductState"]
    assert name_val == "Sentinel Security Suite"
    assert reg_type == fake.REG_DWORD
    assert state_val == PRODUCT_STATE_ENABLED

    assert status.provider_registered is True
    assert status.wmi_visible is True
    assert status.sentinel_is_default_av is True


def test_register_disabled_writes_disabled_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    fake = _install_fake_winreg(monkeypatch)
    bridge = _bridge(_wmi_runner(products=[_sentinel_product(PRODUCT_STATE_DISABLED)]))

    bridge.register(enabled=False)

    av_path = (
        r"SOFTWARE\Microsoft\Security Center\Provider\Av"
        + "\\" + DEFAULT_PRODUCT_GUID
    )
    state_val, _ = fake.store[av_path]["ProductState"]
    assert state_val == PRODUCT_STATE_DISABLED


def test_register_requires_elevation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: False))
    bridge = WindowsSecurityCenterBridge(powershell_runner=_wmi_runner())
    with pytest.raises(SecurityCenterError, match="elevated"):
        bridge.register()


def test_register_requires_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    bridge = WindowsSecurityCenterBridge(powershell_runner=_wmi_runner())
    with pytest.raises(SecurityCenterError, match="Windows"):
        bridge.register()


def test_unregister_removes_provider_keys_and_wmi_instances(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    fake = _install_fake_winreg(monkeypatch)
    removed_wmi: list[str] = []

    def runner(script: str) -> tuple[int, str, str]:
        if "Remove-CimInstance" in script:
            removed_wmi.append(script)
            return 0, "DONE", ""
        return _wmi_runner()(script)

    bridge = _bridge(runner)
    bridge.register(enabled=True)
    status = bridge.unregister()

    assert not any("Security Center\\Provider" in k for k in fake.store)
    assert len(removed_wmi) == 2  # AntiVirusProduct + AntiSpywareProduct
    assert status.provider_registered is False


def test_request_default_av_reports_tamper_protection_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    _install_fake_winreg(monkeypatch)
    bridge = _bridge(_wmi_runner(products=[_sentinel_product()], disable_result="FAILED:tamper"))

    status = bridge.request_default_av()

    assert status.provider_registered is True
    assert status.defender_tamper_protected is True
    assert any("Tamper Protection" in n or "Could not disable" in n for n in status.notes)


def test_request_default_av_success_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    _install_fake_winreg(monkeypatch)
    bridge = _bridge(
        _wmi_runner(products=[_sentinel_product()], disable_result="DISABLED", defender_rt=False)
    )

    status = bridge.request_default_av()

    assert any("disabled" in n.lower() for n in status.notes)
    assert status.defender_realtime_enabled is False


def test_wmi_query_malformed_json_degrades_to_note(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    bridge = _bridge(lambda script: (0, "{not-json", ""))
    status = bridge.query_status()
    assert status.wmi_visible is False
    assert any("Malformed" in n for n in status.notes)


def test_provider_key_detection_reads_product_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(WindowsSecurityCenterBridge, "is_elevated", staticmethod(lambda: True))
    fake = _install_fake_winreg(monkeypatch)
    bridge = _bridge(_wmi_runner())
    bridge.register(enabled=True)

    # Simulate WMI not yet reflecting the product.
    bridge2 = _bridge(_wmi_runner(products=[]))
    status = bridge2.query_status()
    assert status.provider_registered is True
    assert status.wmi_visible is False
    assert any("not visible yet" in n for n in status.notes)
    assert fake.store  # keys still present
