"""Windows Security Center (WSC) registration so Sentinel is recognized as a real antivirus product.

Registers Sentinel under ``HKLM\\SOFTWARE\\Microsoft\\Security Center\\Provider`` and
attempts best-effort ``root\\SecurityCenter2`` WMI product instances. Once a third-party
AV product is registered and enabled, Windows Security Center lists it and Defender
steps down automatically; ``request_default_av`` additionally tries to disable Defender
realtime monitoring and reports honestly when Tamper Protection blocks that step.

Strictly independent of PyQt6 and sentinel.ui. All Win32/registry/WMI access is lazy so
this module imports cleanly on non-Windows hosts.
"""

from __future__ import annotations

import ctypes
import json
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from sentinel.engine.errors import SentinelEngineError

# Must match the Inno Setup AppId in packaging/installer/sentinel_setup.iss so the
# installer-written provider keys and runtime registration describe the same product.
DEFAULT_PRODUCT_GUID = "{7E4C9A1B-8D2F-4E91-9A34-2F8C1D5E6B90}"
DEFAULT_PRODUCT_NAME = "Sentinel Security Suite"
DEFAULT_PRODUCT_VERSION = "1.3.3"
DEFAULT_PUBLISHER = "Sentinel Security"

WSC_PROVIDER_ROOT = r"SOFTWARE\Microsoft\Security Center\Provider"
WSC_AV_SUBKEY = "Av"
WSC_SPYWARE_SUBKEY = "Spyware"
WMI_NAMESPACE = "root/SecurityCenter2"
WMI_AV_CLASS = "AntiVirusProduct"
WMI_SPYWARE_CLASS = "AntiSpywareProduct"

# productState bitmask observed on Windows 10/11 SecurityCenter2 instances.
# 0x1000 = enabled, 0x2000 = signatures up to date; vendor products commonly report
# 0x61100 when fully enabled and current.
PRODUCT_STATE_ENABLED = 0x61100
PRODUCT_STATE_DISABLED = 0x61000
PRODUCT_STATE_BIT_ENABLED = 0x1000

_POWERSHELL_TIMEOUT_SECONDS = 20.0


class SecurityCenterError(SentinelEngineError):
    """Raised when WSC registration or querying fails."""


@dataclass(frozen=True)
class SecurityCenterProduct:
    display_name: str
    instance_guid: str
    product_state: int
    path_to_signed_product_exe: str = ""
    path_to_signed_reporting_exe: str = ""

    @property
    def enabled(self) -> bool:
        return bool(self.product_state & PRODUCT_STATE_BIT_ENABLED)

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "enabled": self.enabled,
        }


@dataclass(frozen=True)
class SecurityCenterStatus:
    platform: str
    is_windows: bool
    is_elevated: bool
    provider_registered: bool
    wmi_visible: bool
    sentinel_is_default_av: bool
    defender_realtime_enabled: Optional[bool]
    defender_tamper_protected: Optional[bool]
    products: tuple[SecurityCenterProduct, ...] = ()
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "is_windows": self.is_windows,
            "is_elevated": self.is_elevated,
            "provider_registered": self.provider_registered,
            "wmi_visible": self.wmi_visible,
            "sentinel_is_default_av": self.sentinel_is_default_av,
            "defender_realtime_enabled": self.defender_realtime_enabled,
            "defender_tamper_protected": self.defender_tamper_protected,
            "products": [p.to_dict() for p in self.products],
            "notes": list(self.notes),
        }


@dataclass
class _RegistrationResult:
    provider_keys_written: list[str] = field(default_factory=list)
    provider_keys_removed: list[str] = field(default_factory=list)
    wmi_instances_created: list[str] = field(default_factory=list)
    wmi_instances_removed: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class WindowsSecurityCenterBridge:
    """Registers/unregisters Sentinel as a Windows Security Center AV product.

    ``powershell_runner`` may be injected for tests; it receives a PowerShell script
    string and must return ``(returncode, stdout, stderr)``.
    """

    def __init__(
        self,
        *,
        product_name: str = DEFAULT_PRODUCT_NAME,
        product_version: str = DEFAULT_PRODUCT_VERSION,
        publisher: str = DEFAULT_PUBLISHER,
        product_guid: str = DEFAULT_PRODUCT_GUID,
        install_dir: Optional[Path] = None,
        powershell_runner: Optional[Callable[[str], tuple[int, str, str]]] = None,
    ) -> None:
        self.product_name = product_name
        self.product_version = product_version
        self.publisher = publisher
        self.product_guid = product_guid
        self.install_dir = Path(install_dir) if install_dir is not None else _default_install_dir()
        self._powershell_runner = powershell_runner
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Platform helpers
    # ------------------------------------------------------------------
    @staticmethod
    def is_supported() -> bool:
        return sys.platform == "win32"

    @staticmethod
    def is_elevated() -> bool:
        if sys.platform != "win32":
            return False
        try:
            shell32 = ctypes.windll.shell32
            shell32.IsUserAnAdmin.restype = ctypes.c_int
            return bool(shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    # ------------------------------------------------------------------
    # PowerShell / WMI plumbing
    # ------------------------------------------------------------------
    def _run_powershell(self, script: str) -> tuple[int, str, str]:
        if self._powershell_runner is not None:
            return self._powershell_runner(script)
        exe = "powershell.exe" if sys.platform == "win32" else "powershell"
        try:
            proc = subprocess.run(
                [exe, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=_POWERSHELL_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 1, "", str(exc)
        return proc.returncode, proc.stdout, proc.stderr

    def _wmi_query_products(self) -> tuple[list[SecurityCenterProduct], Optional[bool], Optional[bool]]:
        """Return (products, defender_realtime_enabled, defender_tamper_protected)."""
        script = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$av = @(Get-CimInstance -Namespace '" + WMI_NAMESPACE + "' -ClassName " + WMI_AV_CLASS +
            " | Select-Object displayName,instanceGuid,productState,pathToSignedProductExe,pathToSignedReportingExe);"
            "$spy = @(Get-CimInstance -Namespace '" + WMI_NAMESPACE + "' -ClassName " + WMI_SPYWARE_CLASS +
            " | Select-Object displayName,instanceGuid,productState,pathToSignedProductExe,pathToSignedReportingExe);"
            "$mp = Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,IsTamperProtected;"
            "$out = [pscustomobject]@{av=@($av); spy=@($spy); defender=$mp};"
            "$out | ConvertTo-Json -Compress -Depth 4"
        )
        code, out, err = self._run_powershell(script)
        if code != 0 and not out.strip():
            raise SecurityCenterError(f"SecurityCenter2 WMI query failed: {err.strip() or 'powershell error'}")
        try:
            data = json.loads(out.strip()) if out.strip() else {}
        except json.JSONDecodeError as exc:
            raise SecurityCenterError(f"Malformed SecurityCenter2 WMI response: {exc}") from exc

        def _parse(items: Any) -> list[SecurityCenterProduct]:
            if isinstance(items, dict):
                items = [items]
            if not isinstance(items, list):
                return []
            products: list[SecurityCenterProduct] = []
            for it in items:
                if not isinstance(it, dict):
                    continue
                try:
                    products.append(
                        SecurityCenterProduct(
                            display_name=str(it.get("displayName") or ""),
                            instance_guid=str(it.get("instanceGuid") or ""),
                            product_state=int(it.get("productState") or 0),
                            path_to_signed_product_exe=str(it.get("pathToSignedProductExe") or ""),
                            path_to_signed_reporting_exe=str(it.get("pathToSignedReportingExe") or ""),
                        )
                    )
                except (TypeError, ValueError):
                    continue
            return products

        products = _parse(data.get("av")) + _parse(data.get("spy"))
        defender = data.get("defender") if isinstance(data.get("defender"), dict) else None
        rt = defender.get("RealTimeProtectionEnabled") if defender else None
        tp = defender.get("IsTamperProtected") if defender else None
        return products, (bool(rt) if rt is not None else None), (bool(tp) if tp is not None else None)

    def _provider_keys_present(self) -> bool:
        """Check whether our provider registration keys exist under HKLM."""
        if sys.platform != "win32":
            return False
        try:
            import winreg  # noqa: PLC0415 - lazy: Windows-only module
        except ImportError:
            return False
        for sub in (WSC_AV_SUBKEY, WSC_SPYWARE_SUBKEY):
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    f"{WSC_PROVIDER_ROOT}\\{sub}\\{self.product_guid}",
                ) as key:
                    name, _ = winreg.QueryValueEx(key, "ProductName")
                    if name == self.product_name:
                        return True
            except OSError:
                continue
        return False

    # ------------------------------------------------------------------
    # Registry writes (installer-equivalent, used by CLI register/unregister)
    # ------------------------------------------------------------------
    def _write_provider_keys(self, product_state: int) -> list[str]:
        written: list[str] = []
        if sys.platform != "win32":
            raise SecurityCenterError("Provider registration requires Windows")
        if not self.is_elevated():
            raise SecurityCenterError(
                "Provider registration requires an elevated (Administrator) process"
            )
        import winreg  # noqa: PLC0415

        exe_path = str(self.install_dir / "Sentinel.exe") if self.install_dir else ""
        values: list[tuple[str, int, Any]] = [
            ("ProductName", winreg.REG_SZ, self.product_name),
            ("ProductState", winreg.REG_DWORD, int(product_state)),
            ("ProductVersion", winreg.REG_SZ, self.product_version),
            ("Publisher", winreg.REG_SZ, self.publisher),
        ]
        if exe_path:
            values.append(("PathToSignedProductExe", winreg.REG_SZ, exe_path))

        for sub in (WSC_AV_SUBKEY, WSC_SPYWARE_SUBKEY):
            path = f"{WSC_PROVIDER_ROOT}\\{sub}\\{self.product_guid}"
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as key:
                for name, reg_type, value in values:
                    winreg.SetValueEx(key, name, 0, reg_type, value)
            written.append(path)
        return written

    def _delete_provider_keys(self) -> list[str]:
        removed: list[str] = []
        if sys.platform != "win32":
            return removed
        try:
            import winreg  # noqa: PLC0415
        except ImportError:
            return removed
        for sub in (WSC_AV_SUBKEY, WSC_SPYWARE_SUBKEY):
            path = f"{WSC_PROVIDER_ROOT}\\{sub}\\{self.product_guid}"
            try:
                winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, path)
                removed.append(path)
            except FileNotFoundError:
                pass
            except OSError:
                pass
        return removed

    # ------------------------------------------------------------------
    # WMI instance registration (best effort - real vendors use a provider DLL)
    # ------------------------------------------------------------------
    def _wmi_register_instances(self, enabled: bool) -> tuple[list[str], list[str]]:
        created: list[str] = []
        notes: list[str] = []
        state = PRODUCT_STATE_ENABLED if enabled else PRODUCT_STATE_DISABLED
        for cls in (WMI_AV_CLASS, WMI_SPYWARE_CLASS):
            script = (
                "$ErrorActionPreference='Stop';"
                "$props = @{"
                f"displayName='{self.product_name}';"
                f"instanceGuid='{self.product_guid}';"
                f"productState={state};"
                f"pathToSignedProductExe='{self.install_dir / 'Sentinel.exe' if self.install_dir else ''}';"
                "pathToSignedReportingExe='';"
                "};"
                f"try {{ New-CimInstance -Namespace '{WMI_NAMESPACE}' -ClassName {cls} -Property $props -ErrorAction Stop | Out-Null; 'CREATED' }}"
                "catch { 'FAILED:' + $_.Exception.Message }"
            )
            code, out, err = self._run_powershell(script)
            text = (out or "").strip()
            if code == 0 and text.startswith("CREATED"):
                created.append(cls)
            else:
                detail = text or err.strip() or f"exit {code}"
                notes.append(
                    f"WMI {cls} instance registration not applied ({detail}); "
                    "registry provider keys carry the registration."
                )
        return created, notes

    def _wmi_remove_instances(self) -> tuple[list[str], list[str]]:
        removed: list[str] = []
        notes: list[str] = []
        for cls in (WMI_AV_CLASS, WMI_SPYWARE_CLASS):
            script = (
                "$ErrorActionPreference='SilentlyContinue';"
                f"Get-CimInstance -Namespace '{WMI_NAMESPACE}' -ClassName {cls} | "
                f"Where-Object {{ $_.instanceGuid -eq '{self.product_guid}' }} | "
                "Remove-CimInstance -ErrorAction SilentlyContinue; 'DONE'"
            )
            code, out, err = self._run_powershell(script)
            if code == 0:
                removed.append(cls)
            else:
                notes.append(f"WMI {cls} instance cleanup reported: {err.strip() or out.strip()}")
        return removed, notes

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def query_status(self) -> SecurityCenterStatus:
        notes: list[str] = []
        products: tuple[SecurityCenterProduct, ...] = ()
        defender_rt: Optional[bool] = None
        defender_tp: Optional[bool] = None

        if not self.is_supported():
            notes.append("Host OS is not Windows; Security Center registration unavailable.")
        else:
            if not self.is_elevated():
                notes.append("Process is not elevated; WMI product query may be limited.")
            try:
                products_list, defender_rt, defender_tp = self._wmi_query_products()
                products = tuple(products_list)
            except SecurityCenterError as exc:
                notes.append(str(exc))

        provider_registered = self._provider_keys_present()
        sentinel_guid = self.product_guid.strip("{}").lower()
        ours = [
            p
            for p in products
            if p.instance_guid.strip("{}").lower() == sentinel_guid
            or self.product_name.lower() in p.display_name.lower()
        ]
        wmi_visible = bool(ours)
        sentinel_default = bool(ours) and all(p.enabled for p in ours)

        if provider_registered and not wmi_visible:
            notes.append(
                "Provider registry keys present; SecurityCenter2 WMI instance not visible yet "
                "(Windows refreshes the WMI view after registration or reboot)."
            )
        if defender_rt:
            notes.append(
                "Windows Defender realtime protection is still enabled; Sentinel is "
                "registered as an additional AV product."
            )

        return SecurityCenterStatus(
            platform=sys.platform,
            is_windows=self.is_supported(),
            is_elevated=self.is_elevated(),
            provider_registered=provider_registered,
            wmi_visible=wmi_visible,
            sentinel_is_default_av=sentinel_default,
            defender_realtime_enabled=defender_rt,
            defender_tamper_protected=defender_tp,
            products=products,
            notes=tuple(notes),
        )

    def register(self, *, enabled: bool = True) -> SecurityCenterStatus:
        """Register Sentinel as an AV/anti-spyware product with Windows Security Center."""
        result = _RegistrationResult()
        if not self.is_supported():
            raise SecurityCenterError("Security Center registration requires Windows")

        with self._lock:
            state = PRODUCT_STATE_ENABLED if enabled else PRODUCT_STATE_DISABLED
            result.provider_keys_written = self._write_provider_keys(state)
            result.wmi_instances_created, wmi_notes = self._wmi_register_instances(enabled)
            result.notes.extend(wmi_notes)

        status = self.query_status()
        all_notes = list(dict.fromkeys(list(result.notes) + list(status.notes)))
        return SecurityCenterStatus(
            platform=status.platform,
            is_windows=status.is_windows,
            is_elevated=status.is_elevated,
            provider_registered=status.provider_registered,
            wmi_visible=status.wmi_visible,
            sentinel_is_default_av=status.sentinel_is_default_av,
            defender_realtime_enabled=status.defender_realtime_enabled,
            defender_tamper_protected=status.defender_tamper_protected,
            products=status.products,
            notes=tuple(all_notes),
        )

    def unregister(self) -> SecurityCenterStatus:
        """Remove Sentinel's Security Center provider registration."""
        if not self.is_supported():
            raise SecurityCenterError("Security Center registration requires Windows")
        with self._lock:
            removed_keys = self._delete_provider_keys()
            removed_wmi, wmi_notes = self._wmi_remove_instances()
        status = self.query_status()
        notes = list(wmi_notes)
        if removed_keys:
            notes.append(f"Removed provider keys: {', '.join(removed_keys)}")
        if removed_wmi:
            notes.append(f"Removed WMI instances: {', '.join(removed_wmi)}")
        if not removed_keys:
            notes.append("No provider registration keys were present.")
        return SecurityCenterStatus(
            platform=status.platform,
            is_windows=status.is_windows,
            is_elevated=status.is_elevated,
            provider_registered=status.provider_registered,
            wmi_visible=status.wmi_visible,
            sentinel_is_default_av=status.sentinel_is_default_av,
            defender_realtime_enabled=status.defender_realtime_enabled,
            defender_tamper_protected=status.defender_tamper_protected,
            products=status.products,
            notes=tuple(notes),
        )

    def set_enabled(self, enabled: bool) -> SecurityCenterStatus:
        """Flip Sentinel's registered product state without rewriting the whole registration."""
        return self.register(enabled=enabled)

    def request_default_av(self) -> SecurityCenterStatus:
        """Register/enabled Sentinel, then attempt to stand down Defender realtime.

        On Windows 10/11 a registered third-party AV causes Security Center to treat it
        as the active product; Defender automatically enters passive mode. We also try
        ``Set-MpPreference -DisableRealtimeMonitoring`` directly — this fails when Tamper
        Protection is on, which is reported honestly rather than claimed as success.
        """
        status = self.register(enabled=True)
        notes = list(status.notes)
        if not self.is_supported():
            return status

        script = (
            "$ErrorActionPreference='Stop';"
            "try { Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop; 'DISABLED' }"
            "catch { 'FAILED:' + $_.Exception.Message }"
        )
        code, out, err = self._run_powershell(script)
        text = (out or "").strip()
        if code == 0 and text.startswith("DISABLED"):
            notes.append("Requested Windows Defender realtime monitoring disabled.")
        else:
            detail = text or err.strip() or f"exit {code}"
            notes.append(
                f"Could not disable Defender realtime monitoring ({detail}); "
                "Tamper Protection or policy may block this. Sentinel remains "
                "registered as an active Security Center AV product."
            )

        refreshed = self.query_status()
        return SecurityCenterStatus(
            platform=refreshed.platform,
            is_windows=refreshed.is_windows,
            is_elevated=refreshed.is_elevated,
            provider_registered=refreshed.provider_registered,
            wmi_visible=refreshed.wmi_visible,
            sentinel_is_default_av=refreshed.sentinel_is_default_av,
            defender_realtime_enabled=refreshed.defender_realtime_enabled,
            defender_tamper_protected=refreshed.defender_tamper_protected,
            products=refreshed.products,
            notes=tuple(notes + [n for n in refreshed.notes if n not in notes]),
        )


def _default_install_dir() -> Optional[Path]:
    if sys.platform != "win32":
        return None
    try:
        import winreg  # noqa: PLC0415

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ) as root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as key:
                        name, _ = winreg.QueryValueEx(key, "DisplayName")
                        if "Sentinel" in str(name):
                            loc, _ = winreg.QueryValueEx(key, "InstallLocation")
                            return Path(str(loc))
                except OSError:
                    continue
    except Exception:
        pass
    return None
