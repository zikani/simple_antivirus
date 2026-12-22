"""Native Windows service and minifilter lifecycle & surface policy manager.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.errors import SentinelEngineError
from sentinel.engine.integrations.windows.protocol import (
    PROTOCOL_VERSION,
    ProtocolValidationError,
    StatusCode,
    SurfaceAction,
    SurfaceFlag,
    SurfaceStatus,
    parse_surface_flag,
)
from sentinel.engine.integrations.windows.transport import (
    NativeServiceTransport,
    UnixDomainServiceTransport,
    Win32NamedPipeTransport,
)
from sentinel.engine.integrations.windows_security_center import WindowsSecurityCenterBridge

class NativeComponentError(SentinelEngineError):
    """Raised when SentinelService or sentinel_minifilter lifecycle operations fail."""


_SC_STATE_CODES = {
    "1": "STOPPED",
    "2": "START_PENDING",
    "3": "STOP_PENDING",
    "4": "RUNNING",
    "5": "CONTINUE_PENDING",
    "6": "PAUSE_PENDING",
    "7": "PAUSED",
}

_TOOL_TIMEOUT_SECONDS = 30.0


@dataclass(frozen=True)
class NativeComponentStatus:
    """Snapshot of the native SentinelService (SCM) and sentinel_minifilter (Filter Manager) state."""

    platform: str
    is_windows: bool
    is_elevated: bool
    service_name: str
    service_installed: bool
    service_state: str
    service_pid: int
    driver_name: str
    driver_loaded: bool
    driver_instances: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "is_windows": self.is_windows,
            "is_elevated": self.is_elevated,
            "service_name": self.service_name,
            "service_installed": self.service_installed,
            "service_state": self.service_state,
            "service_pid": self.service_pid,
            "driver_name": self.driver_name,
            "driver_loaded": self.driver_loaded,
            "driver_instances": list(self.driver_instances),
            "notes": list(self.notes),
        }


class NativeComponentManager:
    """Lifecycle manager for the privileged SentinelService and sentinel_minifilter driver.

    Wraps ``sc.exe`` (Service Control Manager) and ``fltmc.exe`` (Filter Manager control)
    so the Python engine/CLI can install, start, stop, load, unload, and remove the native
    components documented in ``docs/kernel/INSTALLATION.md``. All mutating operations
    require an elevated process and honestly report when the minifilter is not loaded
    (e.g. unsigned driver rejected by Windows).

    ``runner`` may be injected for tests; it receives an argument list and must return
    ``(returncode, stdout, stderr)``.
    """

    DEFAULT_SERVICE_NAME = "SentinelService"
    DEFAULT_DRIVER_NAME = "sentinel_minifilter"

    def __init__(
        self,
        *,
        service_name: str = DEFAULT_SERVICE_NAME,
        driver_name: str = DEFAULT_DRIVER_NAME,
        service_bin_path: Optional[str] = None,
        runner: Optional[Any] = None,
    ) -> None:
        self.service_name = service_name
        self.driver_name = driver_name
        self.service_bin_path = service_bin_path
        self._runner = runner

    # ------------------------------------------------------------------
    # Tool plumbing
    # ------------------------------------------------------------------
    @staticmethod
    def is_supported() -> bool:
        return sys.platform == "win32"

    @staticmethod
    def is_elevated() -> bool:
        return WindowsSecurityCenterBridge.is_elevated()

    def _run(self, args: list[str]) -> tuple[int, str, str]:
        if self._runner is not None:
            return self._runner(args)
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=_TOOL_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 1, "", str(exc)
        return proc.returncode, proc.stdout or "", proc.stderr or ""

    def _require_windows_elevated(self, action: str) -> None:
        if not self.is_supported():
            raise NativeComponentError(f"{action} requires Windows")
        if not self.is_elevated():
            raise NativeComponentError(f"{action} requires an elevated (Administrator) process")

    # ------------------------------------------------------------------
    # Parsing helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_sc_query(out: str) -> tuple[bool, str, int]:
        """Return (installed, state_name, pid) from `sc.exe query` output."""
        installed = "SERVICE_NAME" in out
        state = "UNKNOWN"
        pid = 0
        for line in out.splitlines():
            stripped = line.strip()
            if stripped.upper().startswith("STATE") and ":" in stripped:
                tail = stripped.split(":", 1)[1].strip()
                code = tail.split()[0] if tail.split() else ""
                state = _SC_STATE_CODES.get(code, tail)
            elif stripped.upper().startswith("PID") and ":" in stripped:
                try:
                    pid = int(stripped.split(":", 1)[1].strip())
                except ValueError:
                    pid = 0
        return installed, state, pid

    def _driver_instances(self) -> tuple[str, ...]:
        code, out, _err = self._run(["fltmc.exe", "instances", "-f", self.driver_name])
        if code != 0:
            return ()
        instances: list[str] = []
        for line in out.splitlines():
            stripped = line.strip()
            if not stripped or set(stripped) <= {"-", "="}:
                continue
            parts = stripped.split()
            if parts and parts[0].lower() != "volumename":
                instances.append(parts[0])
        return tuple(instances)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def query_status(self) -> NativeComponentStatus:
        notes: list[str] = []
        service_installed = False
        service_state = "NOT_INSTALLED"
        service_pid = 0
        driver_loaded = False
        driver_instances: tuple[str, ...] = ()

        if self.is_supported():
            code, out, err = self._run(["sc.exe", "query", self.service_name])
            if code == 0:
                service_installed, service_state, service_pid = self._parse_sc_query(out)
            elif "does not exist" in (out + err).lower() or "1060" in (out + err):
                service_state = "NOT_INSTALLED"
            else:
                notes.append(f"sc.exe query failed: {(err or out).strip()[:200]}")

            fcode, fout, ferr = self._run(["fltmc.exe", "filters"])
            if fcode == 0:
                driver_loaded = self.driver_name.lower() in fout.lower()
                if driver_loaded:
                    driver_instances = self._driver_instances()
            else:
                notes.append(f"fltmc.exe filters failed: {(ferr or fout).strip()[:200]}")
        else:
            notes.append("Host OS is not Windows; native components unavailable.")

        if not self.is_elevated():
            notes.append("Process is not elevated; service/driver control operations will fail.")

        return NativeComponentStatus(
            platform=sys.platform,
            is_windows=self.is_supported(),
            is_elevated=self.is_elevated(),
            service_name=self.service_name,
            service_installed=service_installed,
            service_state=service_state,
            service_pid=service_pid,
            driver_name=self.driver_name,
            driver_loaded=driver_loaded,
            driver_instances=driver_instances,
            notes=tuple(notes),
        )

    # -- Service Control Manager -------------------------------------------------
    def create_service(self, *, bin_path: Optional[str] = None) -> NativeComponentStatus:
        """Register SentinelService with the SCM (does not start it)."""
        self._require_windows_elevated("Service creation")
        path = bin_path or self.service_bin_path
        if not path:
            raise NativeComponentError(
                "service_bin_path is required to create SentinelService "
                r"(expected ...\SentinelService.exe)"
            )
        code, out, err = self._run(
            [
                "sc.exe", "create", self.service_name,
                f"binPath= {path}",
                "start= demand",
                "obj= LocalSystem",
            ]
        )
        if code != 0:
            raise NativeComponentError(
                f"sc.exe create {self.service_name} failed: {(err or out).strip()}"
            )
        self._run(
            [
                "sc.exe", "description", self.service_name,
                "Sentinel Core privileged IPC & Filter Manager host service",
            ]
        )
        return self.query_status()

    def start_service(self) -> NativeComponentStatus:
        self._require_windows_elevated("Service start")
        code, out, err = self._run(["sc.exe", "start", self.service_name])
        if code != 0:
            raise NativeComponentError(
                f"sc.exe start {self.service_name} failed: {(err or out).strip()}"
            )
        return self.query_status()

    def stop_service(self) -> NativeComponentStatus:
        self._require_windows_elevated("Service stop")
        code, out, err = self._run(["sc.exe", "stop", self.service_name])
        if code != 0:
            detail = (err or out).strip()
            if "not been started" in detail.lower() or "1062" in detail:
                return self.query_status()
            raise NativeComponentError(f"sc.exe stop {self.service_name} failed: {detail}")
        return self.query_status()

    def delete_service(self) -> NativeComponentStatus:
        self._require_windows_elevated("Service deletion")
        code, out, err = self._run(["sc.exe", "delete", self.service_name])
        if code != 0:
            detail = (err or out).strip()
            if "does not exist" in detail.lower() or "1060" in detail:
                return self.query_status()
            raise NativeComponentError(f"sc.exe delete {self.service_name} failed: {detail}")
        return self.query_status()

    # -- Filter Manager minifilter ------------------------------------------------
    def load_driver(self) -> NativeComponentStatus:
        """Load sentinel_minifilter via Filter Manager (`fltmc load`).

        The .sys must already be installed (signed catalog via INF/pnputil); Windows
        rejects unsigned drivers unless test-signing is enabled.
        """
        self._require_windows_elevated("Driver load")
        code, out, err = self._run(["fltmc.exe", "load", self.driver_name])
        if code != 0:
            raise NativeComponentError(
                f"fltmc load {self.driver_name} failed: {(err or out).strip()} "
                "(driver must be installed and signed; see docs/kernel/INSTALLATION.md)"
            )
        return self.query_status()

    def unload_driver(self) -> NativeComponentStatus:
        self._require_windows_elevated("Driver unload")
        code, out, err = self._run(["fltmc.exe", "unload", self.driver_name])
        if code != 0:
            detail = (err or out).strip()
            if "not found" in detail.lower() or "not loaded" in detail.lower():
                return self.query_status()
            raise NativeComponentError(f"fltmc unload {self.driver_name} failed: {detail}")
        return self.query_status()

    # -- Orchestration -------------------------------------------------------------
    def install(self, *, bin_path: Optional[str] = None) -> NativeComponentStatus:
        """Create + start SentinelService, then load the minifilter (best effort)."""
        status = self.create_service(bin_path=bin_path)
        status = self.start_service()
        try:
            status = self.load_driver()
        except NativeComponentError as exc:
            notes = list(status.notes) + [str(exc)]
            status = NativeComponentStatus(
                platform=status.platform,
                is_windows=status.is_windows,
                is_elevated=status.is_elevated,
                service_name=status.service_name,
                service_installed=status.service_installed,
                service_state=status.service_state,
                service_pid=status.service_pid,
                driver_name=status.driver_name,
                driver_loaded=status.driver_loaded,
                driver_instances=status.driver_instances,
                notes=tuple(notes),
            )
        return status

    def uninstall(self) -> NativeComponentStatus:
        """Stop SentinelService, unload the minifilter, and delete the service."""
        self.stop_service()
        try:
            self.unload_driver()
        except NativeComponentError:
            pass
        return self.delete_service()

    # -- Independent kernel surface controls & kill-switch -------------------------
    def _open_ipc_transport(
        self,
        *,
        transport: Optional[NativeServiceTransport] = None,
        socket_path: Optional[Path] = None,
    ) -> NativeServiceTransport:
        if transport is not None:
            return transport
        if socket_path is not None:
            return UnixDomainServiceTransport(socket_path)
        self._require_windows_elevated("Kernel surface control")
        return Win32NamedPipeTransport()

    def query_surface_status(
        self,
        *,
        transport: Optional[NativeServiceTransport] = None,
        socket_path: Optional[Path] = None,
    ) -> dict[str, Any]:
        """Return read-only surface policy status; defaults honestly when disconnected."""
        if transport is None and socket_path is None and not self.is_supported():
            return {
                **SurfaceStatus().to_dict(),
                "ipc_connected": False,
                "control_channel": "cli_only_windows_elevated",
                "note": "Non-Windows host; kernel surface enforcement is unavailable.",
            }
        try:
            tr = (
                transport
                if transport is not None
                else (
                    UnixDomainServiceTransport(socket_path)
                    if socket_path is not None
                    else Win32NamedPipeTransport()
                )
            )
            code, st = tr.query_surface_status()
            if code == StatusCode.OK and st is not None:
                return {
                    **st.to_dict(),
                    "ipc_connected": True,
                    "control_channel": "cli_only",
                    "note": "Surface controls are opt-in via CLI only; desktop UI is read-only.",
                }
            return {
                **SurfaceStatus().to_dict(),
                "ipc_connected": False,
                "ipc_status": code.value,
                "control_channel": "cli_only",
                "note": f"Service returned {code.value} for surface status query.",
            }
        except Exception as exc:
            return {
                **SurfaceStatus().to_dict(),
                "ipc_connected": False,
                "control_channel": "cli_only",
                "note": f"Native service IPC unavailable: {exc}",
            }

    def apply_surface_command(
        self,
        *,
        action: SurfaceAction,
        surface: SurfaceFlag = SurfaceFlag.NONE,
        policy_version: int = 2,
        transport: Optional[NativeServiceTransport] = None,
        socket_path: Optional[Path] = None,
    ) -> dict[str, Any]:
        """Send an opt-in surface control or offline kill-switch command over IPC."""
        tr = self._open_ipc_transport(transport=transport, socket_path=socket_path)
        try:
            code, st = tr.send_surface_command(
                action=action,
                surface_mask=surface,
                policy_version=policy_version,
            )
        except Exception as exc:
            raise NativeComponentError(f"Surface control IPC failed: {exc}") from exc
        if code != StatusCode.OK or st is None:
            raise NativeComponentError(f"Surface command rejected by service: {code.value}")
        return {
            **st.to_dict(),
            "ipc_connected": True,
            "action_applied": action.name.lower(),
            "control_channel": "cli_only",
        }

    def engage_kill_switch(
        self,
        *,
        transport: Optional[NativeServiceTransport] = None,
        socket_path: Optional[Path] = None,
    ) -> dict[str, Any]:
        """Engage the offline kernel kill-switch (forces telemetry_only & clears surfaces)."""
        return self.apply_surface_command(
            action=SurfaceAction.KILL_SWITCH,
            surface=SurfaceFlag.NONE,
            policy_version=0,
            transport=transport,
            socket_path=socket_path,
        )
