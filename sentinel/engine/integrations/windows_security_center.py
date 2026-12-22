"""Read-only Windows Security Center diagnostics and Phase 0 integration boundary.

Replaces unsupported HKLM\\SOFTWARE\\Microsoft\\Security Center\\Provider writes,
SecurityCenter2 WMI instance creation, and Set-MpPreference Defender-disable logic
with truthful capability gating and read-only diagnostics.

Strictly independent of PyQt6 and sentinel.ui. All Win32/registry/WMI access is
lazy and read-only so this module imports cleanly on non-Windows hosts.
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
from enum import Enum
import json
from pathlib import Path
import subprocess  # nosec B404
import sys
import threading
from typing import Any, Callable, Optional

from sentinel.engine.errors import SentinelEngineError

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

PRODUCT_STATE_ENABLED = 0x61100
PRODUCT_STATE_DISABLED = 0x61000
PRODUCT_STATE_BIT_ENABLED = 0x1000

_POWERSHELL_TIMEOUT_SECONDS = 20.0


class SecurityCenterError(SentinelEngineError):
    """Raised when Windows Security integration or diagnostics cannot proceed."""


class RegistrationState(str, Enum):
    """Truthful OS integration and registration state."""

    UNKNOWN = "unknown"
    NOT_REGISTERED = "not_registered"
    REGISTERED_NOT_PRIMARY = "registered_not_primary"
    PRIMARY_CONFIRMED = "primary_confirmed"
    PROTECTION_DEGRADED = "protection_degraded"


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
class WindowsProtectionStatus:
    """Normalized read-only Windows Security Center and Sentinel protection state."""

    platform: str
    os_supported: bool
    is_elevated: bool
    registration_supported: bool
    registration_state: str
    sentinel_protection_state: str = "unknown"
    definitions_current: Optional[bool] = None
    realtime_pipeline_healthy: Optional[bool] = None
    native_service_healthy: Optional[bool] = None
    native_driver_healthy: Optional[bool] = None
    defender_realtime_state: str = "unknown"
    defender_realtime_enabled: Optional[bool] = None
    defender_tamper_protected: Optional[bool] = None
    primary_av_confirmed: bool = False
    provider_registered: bool = False
    wmi_visible: bool = False
    os_build: str = ""
    products: tuple[SecurityCenterProduct, ...] = ()
    diagnostics: tuple[str, ...] = ()

    @property
    def is_windows(self) -> bool:
        return self.os_supported

    @property
    def sentinel_is_default_av(self) -> bool:
        return self.primary_av_confirmed

    @property
    def notes(self) -> tuple[str, ...]:
        return self.diagnostics

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "os_supported": self.os_supported,
            "os_build": self.os_build,
            "is_windows": self.is_windows,
            "is_elevated": self.is_elevated,
            "registration_supported": self.registration_supported,
            "registration_state": self.registration_state,
            "sentinel_protection_state": self.sentinel_protection_state,
            "definitions_current": self.definitions_current,
            "realtime_pipeline_healthy": self.realtime_pipeline_healthy,
            "native_service_healthy": self.native_service_healthy,
            "native_driver_healthy": self.native_driver_healthy,
            "defender_realtime_state": self.defender_realtime_state,
            "defender_realtime_enabled": self.defender_realtime_enabled,
            "defender_tamper_protected": self.defender_tamper_protected,
            "primary_av_confirmed": self.primary_av_confirmed,
            "sentinel_is_default_av": self.sentinel_is_default_av,
            "provider_registered": self.provider_registered,
            "wmi_visible": self.wmi_visible,
            "products": [p.to_dict() for p in self.products],
            "diagnostics": list(self.diagnostics),
            "notes": list(self.diagnostics),
        }


SecurityCenterStatus = WindowsProtectionStatus


@dataclass(frozen=True)
class WindowsIntegrationCapabilities:
    """Explicit OS build, signing, and MVI program eligibility assessment."""

    platform: str
    os_supported: bool
    os_build: str
    is_elevated: bool
    mvi_enrolled: bool
    signing_verified: bool
    wesp_eligible: bool
    registration_supported: bool
    mode: str
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "os_supported": self.os_supported,
            "os_build": self.os_build,
            "is_elevated": self.is_elevated,
            "mvi_enrolled": self.mvi_enrolled,
            "signing_verified": self.signing_verified,
            "wesp_eligible": self.wesp_eligible,
            "registration_supported": self.registration_supported,
            "mode": self.mode,
            "reasons": list(self.reasons),
        }


class WindowsIntegrationPolicy:
    """Gate optional Windows Security registration by OS, signing, MVI, and health."""

    def __init__(
        self,
        *,
        mvi_enrolled: bool = False,
        signing_verified: bool = False,
    ) -> None:
        self.mvi_enrolled = bool(mvi_enrolled)
        self.signing_verified = bool(signing_verified)

    @staticmethod
    def _is_wesp_baseline_build(os_build: str) -> bool:
        parts = [int(p) for p in os_build.split(".") if p.isdigit()]
        if len(parts) < 3:
            return False
        major, _minor, build = parts[0], parts[1], parts[2]
        revision = parts[3] if len(parts) > 3 else 0
        if major < 10:
            return False
        return (build > 26200) or (build == 26200 and revision >= 9818)

    def evaluate(
        self,
        *,
        os_supported: bool,
        os_build: str = "",
        is_elevated: bool = False,
        product_healthy: Optional[bool] = None,
    ) -> WindowsIntegrationCapabilities:
        reasons: list[str] = []
        wesp_eligible = bool(os_supported and self._is_wesp_baseline_build(os_build))
        if not os_supported:
            reasons.append("Host OS is not Windows; Windows Security Center integration unavailable.")
        if not self.mvi_enrolled:
            reasons.append(
                "Microsoft Virus Initiative (MVI) partner onboarding is required for supported primary AV registration."
            )
        if not self.signing_verified:
            reasons.append(
                "Authorized code signing / Artifact Signing verification is required before Windows Security registration."
            )
        if product_healthy is False:
            reasons.append(
                "Sentinel protection health is degraded; primary antivirus registration is withheld."
            )

        registration_supported = bool(
            os_supported
            and self.mvi_enrolled
            and self.signing_verified
            and (product_healthy is not False)
        )
        mode = "authorized_registration" if registration_supported else "compatible_alongside_defender"
        return WindowsIntegrationCapabilities(
            platform=sys.platform,
            os_supported=os_supported,
            os_build=os_build,
            is_elevated=is_elevated,
            mvi_enrolled=self.mvi_enrolled,
            signing_verified=self.signing_verified,
            wesp_eligible=wesp_eligible,
            registration_supported=registration_supported,
            mode=mode,
            reasons=tuple(reasons),
        )


class WindowsSecurityDiagnostics:
    """Read-only diagnostics collector for Windows Security Center and Defender state."""

    def __init__(
        self,
        *,
        product_name: str = DEFAULT_PRODUCT_NAME,
        product_guid: str = DEFAULT_PRODUCT_GUID,
        powershell_runner: Optional[Callable[[str], tuple[int, str, str]]] = None,
    ) -> None:
        self.product_name = product_name
        self.product_guid = product_guid
        self._powershell_runner = powershell_runner

    def _run_powershell(self, script: str) -> tuple[int, str, str]:
        if self._powershell_runner is not None:
            return self._powershell_runner(script)
        exe = "powershell.exe" if sys.platform == "win32" else "powershell"
        try:
            proc = subprocess.run(  # nosec B603
                [exe, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=_POWERSHELL_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 1, "", str(exc)
        return proc.returncode, proc.stdout, proc.stderr

    def read_security_center_state(
        self,
    ) -> tuple[list[SecurityCenterProduct], Optional[bool], Optional[bool], str]:
        """Query SecurityCenter2 WMI and Defender status read-only."""
        script = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$av = @(Get-CimInstance -Namespace '" + WMI_NAMESPACE + "' -ClassName " + WMI_AV_CLASS +
            " | Select-Object displayName,instanceGuid,productState,pathToSignedProductExe,pathToSignedReportingExe);"
            "$spy = @(Get-CimInstance -Namespace '" + WMI_NAMESPACE + "' -ClassName " + WMI_SPYWARE_CLASS +
            " | Select-Object displayName,instanceGuid,productState,pathToSignedProductExe,pathToSignedReportingExe);"
            "$mp = Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,IsTamperProtected;"
            "$build = [System.Environment]::OSVersion.Version.ToString();"
            "$out = [pscustomobject]@{av=@($av); spy=@($spy); defender=$mp; osBuild=$build};"
            "$out | ConvertTo-Json -Compress -Depth 4"
        )
        code, out, err = self._run_powershell(script)
        if code != 0 and not out.strip():
            raise SecurityCenterError(
                f"SecurityCenter2 read-only query failed: {err.strip() or 'powershell error'}"
            )
        try:
            data = json.loads(out.strip()) if out.strip() else {}
        except json.JSONDecodeError as exc:
            raise SecurityCenterError(f"Malformed SecurityCenter2 diagnostic response: {exc}") from exc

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
        os_build = str(data.get("osBuild") or "")
        return (
            products,
            (bool(rt) if rt is not None else None),
            (bool(tp) if tp is not None else None),
            os_build,
        )

    def provider_keys_present(self) -> bool:
        """Read-only check for whether legacy provider keys already exist under HKLM."""
        if sys.platform != "win32":
            return False
        try:
            import winreg  # noqa: PLC0415 - lazy: Windows-only stdlib module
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


class WindowsSecurityIntegration:
    """Adapter boundary for read-only Windows Security Center diagnostics and eligibility gating."""

    def __init__(
        self,
        *,
        product_name: str = DEFAULT_PRODUCT_NAME,
        product_version: str = DEFAULT_PRODUCT_VERSION,
        publisher: str = DEFAULT_PUBLISHER,
        product_guid: str = DEFAULT_PRODUCT_GUID,
        install_dir: Optional[Path] = None,
        powershell_runner: Optional[Callable[[str], tuple[int, str, str]]] = None,
        policy: Optional[WindowsIntegrationPolicy] = None,
    ) -> None:
        self.product_name = product_name
        self.product_version = product_version
        self.publisher = publisher
        self.product_guid = product_guid
        self.install_dir = Path(install_dir) if install_dir is not None else _default_install_dir()
        self._powershell_runner = powershell_runner
        self.policy = policy or WindowsIntegrationPolicy()
        self.diagnostics = WindowsSecurityDiagnostics(
            product_name=product_name,
            product_guid=product_guid,
            powershell_runner=powershell_runner,
        )
        self._lock = threading.Lock()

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

    def query_capabilities(
        self,
        *,
        os_build: str = "",
        product_healthy: Optional[bool] = None,
    ) -> WindowsIntegrationCapabilities:
        """Assess OS/build support and MVI/signing eligibility without mutating OS state."""
        return self.policy.evaluate(
            os_supported=self.is_supported(),
            os_build=os_build,
            is_elevated=self.is_elevated(),
            product_healthy=product_healthy,
        )

    def query_status(
        self,
        *,
        sentinel_protection_state: str = "unknown",
        definitions_current: Optional[bool] = None,
        realtime_pipeline_healthy: Optional[bool] = None,
        native_service_healthy: Optional[bool] = None,
        native_driver_healthy: Optional[bool] = None,
    ) -> WindowsProtectionStatus:
        """Return truthful Windows Security Center diagnostics and protection status."""
        diagnostics_notes: list[str] = []
        products: tuple[SecurityCenterProduct, ...] = ()
        defender_rt: Optional[bool] = None
        defender_tp: Optional[bool] = None
        os_build = ""
        query_succeeded = False

        os_supported = self.is_supported()
        is_elevated = self.is_elevated()

        if not os_supported:
            diagnostics_notes.append(
                "Host OS is not Windows; Security Center diagnostics unavailable."
            )
        else:
            if not is_elevated:
                diagnostics_notes.append(
                    "Process is not elevated; Security Center WMI details may be partial."
                )
            try:
                (
                    products_list,
                    defender_rt,
                    defender_tp,
                    os_build,
                ) = self.diagnostics.read_security_center_state()
                products = tuple(products_list)
                query_succeeded = True
            except SecurityCenterError as exc:
                diagnostics_notes.append(str(exc))

        product_healthy: Optional[bool] = None
        if sentinel_protection_state != "unknown":
            product_healthy = (
                sentinel_protection_state == "active"
                and definitions_current is not False
                and realtime_pipeline_healthy is not False
            )

        caps = self.query_capabilities(os_build=os_build, product_healthy=product_healthy)
        diagnostics_notes.extend(caps.reasons)

        provider_registered = self.diagnostics.provider_keys_present() if os_supported else False
        sentinel_guid = self.product_guid.strip("{}").lower()
        ours = [
            p
            for p in products
            if p.instance_guid.strip("{}").lower() == sentinel_guid
            or self.product_name.lower() in p.display_name.lower()
        ]
        wmi_visible = bool(ours)

        if defender_rt is True:
            defender_realtime_state = "enabled"
            diagnostics_notes.append(
                "Windows Defender realtime protection is active; Sentinel is running alongside Defender."
            )
        elif defender_rt is False:
            defender_realtime_state = "disabled"
        else:
            defender_realtime_state = "unknown"

        primary_av_confirmed = False
        if not os_supported:
            registration_state = RegistrationState.NOT_REGISTERED.value
        elif not query_succeeded:
            registration_state = RegistrationState.UNKNOWN.value
        elif not wmi_visible:
            registration_state = RegistrationState.NOT_REGISTERED.value
        elif product_healthy is False:
            registration_state = RegistrationState.PROTECTION_DEGRADED.value
        elif (
            caps.registration_supported
            and defender_rt is False
            and all(p.enabled for p in ours)
        ):
            registration_state = RegistrationState.PRIMARY_CONFIRMED.value
            primary_av_confirmed = True
        else:
            registration_state = RegistrationState.REGISTERED_NOT_PRIMARY.value

        if provider_registered and not wmi_visible:
            diagnostics_notes.append(
                "Legacy provider registry key detected, but Windows Security Center does not confirm registration."
            )

        return WindowsProtectionStatus(
            platform=sys.platform,
            os_supported=os_supported,
            os_build=os_build,
            is_elevated=is_elevated,
            registration_supported=caps.registration_supported,
            registration_state=registration_state,
            sentinel_protection_state=sentinel_protection_state,
            definitions_current=definitions_current,
            realtime_pipeline_healthy=realtime_pipeline_healthy,
            native_service_healthy=native_service_healthy,
            native_driver_healthy=native_driver_healthy,
            defender_realtime_state=defender_realtime_state,
            defender_realtime_enabled=defender_rt,
            defender_tamper_protected=defender_tp,
            primary_av_confirmed=primary_av_confirmed,
            provider_registered=provider_registered,
            wmi_visible=wmi_visible,
            products=products,
            diagnostics=tuple(dict.fromkeys(diagnostics_notes)),
        )

    def register(self, *, enabled: bool = True) -> WindowsProtectionStatus:  # noqa: ARG002
        """Refuse unsupported HKLM/WMI Security Center spoofing (Phase 0 fail-closed)."""
        raise SecurityCenterError(
            "Unsupported Windows Security Center registry/WMI registration was removed. "
            "Supported registration requires Microsoft Virus Initiative (MVI) approval and authorized APIs."
        )

    def unregister(self) -> WindowsProtectionStatus:
        """Refuse unsupported HKLM/WMI provider key manipulation."""
        raise SecurityCenterError(
            "Unsupported Windows Security Center provider manipulation was removed."
        )


WindowsSecurityCenterBridge = WindowsSecurityIntegration


class WSCLifecycleState(str, Enum):
    """Section 13.4 Windows Security Center registration lifecycle states."""

    NOT_REGISTERED = "not_registered"
    PENDING = "pending"
    REGISTERED = "registered"
    HEALTH_REPORTING = "health_reporting"
    DEREGISTERING = "deregistering"


ALLOWED_WSC_TRANSITIONS: dict[WSCLifecycleState, frozenset[WSCLifecycleState]] = {
    WSCLifecycleState.NOT_REGISTERED: frozenset({WSCLifecycleState.PENDING}),
    WSCLifecycleState.PENDING: frozenset(
        {WSCLifecycleState.REGISTERED, WSCLifecycleState.NOT_REGISTERED, WSCLifecycleState.DEREGISTERING}
    ),
    WSCLifecycleState.REGISTERED: frozenset(
        {WSCLifecycleState.HEALTH_REPORTING, WSCLifecycleState.DEREGISTERING}
    ),
    WSCLifecycleState.HEALTH_REPORTING: frozenset(
        {WSCLifecycleState.REGISTERED, WSCLifecycleState.DEREGISTERING}
    ),
    WSCLifecycleState.DEREGISTERING: frozenset({WSCLifecycleState.NOT_REGISTERED}),
}


@dataclass(frozen=True)
class WSCLifecycleSnapshot:
    state: WSCLifecycleState
    health_gate_passed: bool
    health_gate_reasons: tuple[str, ...]
    orphan_detected: bool
    last_error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "health_gate_passed": self.health_gate_passed,
            "health_gate_reasons": list(self.health_gate_reasons),
            "orphan_detected": self.orphan_detected,
            "last_error": self.last_error,
        }


class WSCLifecycleManager:
    """Testable WSC registration lifecycle state machine (Section 13.4).

    Never mutates OS Security Center state directly: ``_write_wsc_registration()``
    intentionally raises ``NotImplementedError`` until an approved Microsoft-sanctioned
    registration API is established.
    """

    def __init__(self, initial_state: WSCLifecycleState = WSCLifecycleState.NOT_REGISTERED) -> None:
        self._state = initial_state
        self._orphan_detected = False
        self._last_error: Optional[str] = None
        self._lock = threading.Lock()

    @property
    def state(self) -> WSCLifecycleState:
        with self._lock:
            return self._state

    @staticmethod
    def evaluate_health_gate(
        *,
        definitions_current: bool,
        realtime_running: bool,
        driver_loaded: bool,
        fault_injection_passed: bool,
    ) -> tuple[bool, tuple[str, ...]]:
        reasons: list[str] = []
        if not definitions_current:
            reasons.append("Definitions are stale or unverified.")
        if not realtime_running:
            reasons.append("Real-time protection pipeline is not running.")
        if not driver_loaded:
            reasons.append("Kernel minifilter driver is not loaded or responsive.")
        if not fault_injection_passed:
            reasons.append("Section 12 fail-open fault-injection checks have not passed.")
        return (len(reasons) == 0, tuple(reasons))

    def _write_wsc_registration(self, *, register: bool) -> None:  # noqa: ARG002
        """Intentionally unimplemented OS write boundary (requires MVI-sanctioned API)."""
        raise NotImplementedError(
            "Direct Windows Security Center registration writes are intentionally unimplemented "
            "pending an approved, Microsoft-sanctioned integration path."
        )

    def transition(
        self,
        target: WSCLifecycleState,
        *,
        definitions_current: bool = False,
        realtime_running: bool = False,
        driver_loaded: bool = False,
        fault_injection_passed: bool = False,
    ) -> WSCLifecycleSnapshot:
        gate_ok, gate_reasons = self.evaluate_health_gate(
            definitions_current=definitions_current,
            realtime_running=realtime_running,
            driver_loaded=driver_loaded,
            fault_injection_passed=fault_injection_passed,
        )
        with self._lock:
            allowed = ALLOWED_WSC_TRANSITIONS.get(self._state, frozenset())
            if target not in allowed:
                msg = f"Invalid WSC lifecycle transition: {self._state.value} -> {target.value}"
                self._last_error = msg
                raise SecurityCenterError(msg)
            if target in (WSCLifecycleState.REGISTERED, WSCLifecycleState.HEALTH_REPORTING) and not gate_ok:
                msg = f"WSC health gate blocked transition to {target.value}: {'; '.join(gate_reasons)}"
                self._last_error = msg
                raise SecurityCenterError(msg)
            self._state = target
            self._last_error = None
            return WSCLifecycleSnapshot(
                state=self._state,
                health_gate_passed=gate_ok,
                health_gate_reasons=gate_reasons,
                orphan_detected=self._orphan_detected,
                last_error=self._last_error,
            )

    def reconcile_observed_state(
        self,
        *,
        wmi_visible: bool,
        provider_key_present: bool,
        service_running: bool,
        definitions_current: bool = False,
        realtime_running: bool = False,
        driver_loaded: bool = False,
        fault_injection_passed: bool = False,
    ) -> WSCLifecycleSnapshot:
        """Derive lifecycle state from observed OS state and detect orphaned registrations."""
        gate_ok, gate_reasons = self.evaluate_health_gate(
            definitions_current=definitions_current,
            realtime_running=realtime_running,
            driver_loaded=driver_loaded,
            fault_injection_passed=fault_injection_passed,
        )
        with self._lock:
            orphan = bool((wmi_visible or provider_key_present) and not service_running)
            self._orphan_detected = orphan
            if not wmi_visible and not provider_key_present:
                self._state = WSCLifecycleState.NOT_REGISTERED
            elif orphan:
                self._state = WSCLifecycleState.DEREGISTERING
            elif wmi_visible and gate_ok:
                self._state = WSCLifecycleState.HEALTH_REPORTING
            elif wmi_visible:
                self._state = WSCLifecycleState.REGISTERED
            else:
                self._state = WSCLifecycleState.PENDING
            return WSCLifecycleSnapshot(
                state=self._state,
                health_gate_passed=gate_ok,
                health_gate_reasons=gate_reasons,
                orphan_detected=self._orphan_detected,
                last_error=self._last_error,
            )

    def attempt_register(self) -> WSCLifecycleSnapshot:
        """Transition to PENDING and invoke the unimplemented OS write boundary safely."""
        with self._lock:
            if self._state == WSCLifecycleState.NOT_REGISTERED:
                self._state = WSCLifecycleState.PENDING
        try:
            self._write_wsc_registration(register=True)
        except NotImplementedError as exc:
            with self._lock:
                self._last_error = str(exc)
                self._state = WSCLifecycleState.NOT_REGISTERED
                return WSCLifecycleSnapshot(
                    state=self._state,
                    health_gate_passed=False,
                    health_gate_reasons=(str(exc),),
                    orphan_detected=self._orphan_detected,
                    last_error=self._last_error,
                )
        raise AssertionError("Unreachable: _write_wsc_registration must remain unimplemented.")

    def deregister(self, *, residual_keys_present: bool = False) -> WSCLifecycleSnapshot:
        """Transition safely through DEREGISTERING and flag any residual orphan keys."""
        with self._lock:
            if self._state != WSCLifecycleState.NOT_REGISTERED:
                self._state = WSCLifecycleState.DEREGISTERING
            self._orphan_detected = bool(residual_keys_present)
            if not residual_keys_present:
                self._state = WSCLifecycleState.NOT_REGISTERED
                self._last_error = None
            else:
                self._last_error = "Residual WSC registration keys detected after deregistration."
            return WSCLifecycleSnapshot(
                state=self._state,
                health_gate_passed=False,
                health_gate_reasons=(),
                orphan_detected=self._orphan_detected,
                last_error=self._last_error,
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
