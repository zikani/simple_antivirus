"""Single protection and Windows OS integration health aggregator (Phase 1 / WDI-008 / Section 7).

Combines Sentinel engine detector/definition/self-defense health, RealTimeProtection
user-mode telemetry, independent native service/driver audit, update & remediation readiness,
and read-only Windows Security Center / Defender state into one authoritative model.

Strictly independent of PyQt6 and sentinel.ui so CLI, REST service, and desktop UI derive
from the exact same health evaluation.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Optional

from sentinel.engine.integrations.windows_security_center import (
    RegistrationState,
    WindowsIntegrationPolicy,
    WindowsProtectionStatus,
    WindowsSecurityIntegration,
)
from sentinel.engine.scanning.workers import get_pipeline_backpressure_metrics


@dataclass(frozen=True)
class UnifiedProtectionStatus:
    """Single source of truth for protection health, coverage scope, and OS integration."""

    state: str
    sentinel_active: bool
    degraded: bool
    coverage_scope: str
    system_wide_coverage: bool
    native_service_healthy: bool
    native_driver_healthy: bool
    ipc_connected: bool
    kernel_mode_verified: bool
    definitions_current: bool
    definition_freshness: str
    definition_version: str
    update_healthy: bool
    last_update_error: Optional[str]
    remediation_ready: bool
    remediation_error: Optional[str]
    detectors_ready: int
    detectors_total: int
    degraded_detectors: tuple[str, ...]
    failed_detectors: tuple[str, ...]
    stuck_detector_workers: int
    self_defense_healthy: bool
    windows_registration_confirmed: bool
    windows_registration_state: str
    primary_av_confirmed: bool
    defender_realtime_state: str
    defender_active: Optional[bool]
    os_supported: bool
    os_build: str
    reasons: tuple[str, ...] = field(default_factory=tuple)
    diagnostics: tuple[str, ...] = field(default_factory=tuple)
    realtime: dict[str, Any] = field(default_factory=dict)
    native: dict[str, Any] = field(default_factory=dict)
    windows: dict[str, Any] = field(default_factory=dict)
    pipeline_backpressure: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "sentinel_active": self.sentinel_active,
            "degraded": self.degraded,
            "coverage_scope": self.coverage_scope,
            "system_wide_coverage": self.system_wide_coverage,
            "native_service_healthy": self.native_service_healthy,
            "native_driver_healthy": self.native_driver_healthy,
            "ipc_connected": self.ipc_connected,
            "kernel_mode_verified": self.kernel_mode_verified,
            "definitions_current": self.definitions_current,
            "definition_freshness": self.definition_freshness,
            "definition_version": self.definition_version,
            "update_healthy": self.update_healthy,
            "last_update_error": self.last_update_error,
            "remediation_ready": self.remediation_ready,
            "remediation_error": self.remediation_error,
            "detectors_ready": self.detectors_ready,
            "detectors_total": self.detectors_total,
            "degraded_detectors": list(self.degraded_detectors),
            "failed_detectors": list(self.failed_detectors),
            "stuck_detector_workers": self.stuck_detector_workers,
            "self_defense_healthy": self.self_defense_healthy,
            "windows_registration_confirmed": self.windows_registration_confirmed,
            "windows_registration_state": self.windows_registration_state,
            "primary_av_confirmed": self.primary_av_confirmed,
            "defender_realtime_state": self.defender_realtime_state,
            "defender_active": self.defender_active,
            "os_supported": self.os_supported,
            "os_build": self.os_build,
            "reasons": list(self.reasons),
            "diagnostics": list(self.diagnostics),
            "realtime": dict(self.realtime),
            "native": dict(self.native),
            "windows": dict(self.windows),
            "pipeline_backpressure": dict(self.pipeline_backpressure),
        }


def query_native_component_audit(
    *,
    engine: Any = None,
) -> dict[str, Any]:
    """Independently audit SentinelService, named-pipe IPC, and sentinel_minifilter."""
    bridge_service_running = False
    bridge_driver_connected = False
    bridge_engine_connected = False
    parity_mgr = getattr(engine, "_parity_manager", None) if engine is not None else None
    if parity_mgr is not None:
        try:
            bh = parity_mgr.bridge.get_health()
            bridge_service_running = bool(bh.service_running)
            bridge_driver_connected = bool(bh.driver_connected)
            bridge_engine_connected = bool(bh.engine_connected)
        except Exception:
            pass

    service_installed = False
    service_state = "NOT_INSTALLED"
    service_pid = 0
    driver_loaded = False
    driver_instances: list[str] = []
    notes: list[str] = []

    if sys.platform == "win32":
        try:
            from sentinel.engine.integrations.windows_service import NativeComponentManager

            st = NativeComponentManager().query_status()
            service_installed = bool(st.service_installed)
            service_state = str(st.service_state)
            service_pid = int(st.service_pid)
            driver_loaded = bool(st.driver_loaded)
            driver_instances = list(st.driver_instances)
            notes = list(st.notes)
        except Exception as exc:
            notes.append(f"Native component query failed: {exc}")
    else:
        notes.append("Host OS is not Windows; native Windows service/minifilter unavailable.")

    native_service_healthy = bool(
        bridge_service_running or (service_installed and service_state.upper() == "RUNNING")
    )
    native_driver_healthy = bool(bridge_driver_connected or driver_loaded)
    ipc_connected = bool(bridge_engine_connected or (bridge_service_running and bridge_driver_connected))
    system_wide_coverage = bool(native_service_healthy and native_driver_healthy)

    return {
        "platform": sys.platform,
        "service_installed": service_installed,
        "service_state": service_state,
        "service_pid": service_pid,
        "service_healthy": native_service_healthy,
        "driver_loaded": driver_loaded,
        "driver_instances": driver_instances,
        "driver_healthy": native_driver_healthy,
        "ipc_connected": ipc_connected,
        "kernel_mode_verified": system_wide_coverage,
        "system_wide_coverage": system_wide_coverage,
        "notes": notes,
    }


def aggregate_protection_health(
    *,
    engine: Any = None,
    realtime_health: Optional[dict[str, Any]] = None,
    native_audit: Optional[dict[str, Any]] = None,
    windows_status: Optional[WindowsProtectionStatus] = None,
    include_windows_diagnostics: bool = False,
    last_update_error: Optional[str] = None,
    remediation_ready: Optional[bool] = None,
    remediation_error: Optional[str] = None,
) -> UnifiedProtectionStatus:
    """Compute a unified, non-collapsed protection and Windows integration health snapshot."""
    reasons: list[str] = []
    diagnostics: list[str] = []

    engine_health = engine.get_protection_health() if engine is not None else None
    if engine_health is not None:
        def_version = str(engine_health.definition_version)
        def_freshness = str(engine_health.definition_freshness)
        detectors_ready = int(engine_health.detectors_ready)
        detectors_total = int(engine_health.detectors_total)
        degraded_detectors = tuple(engine_health.degraded_detectors)
        failed_detectors = tuple(engine_health.failed_detectors)
        stuck_workers = int(engine_health.stuck_detector_workers)
        self_defense_healthy = bool(engine_health.self_defense_healthy)
        reasons.extend(engine_health.reasons)
    else:
        rt = realtime_health or {}
        def_version = str(rt.get("definition_version", "0.0.0"))
        def_freshness = str(rt.get("definition_freshness", "unknown"))
        detectors_ready = int(rt.get("detectors_ready", 0))
        detectors_total = int(rt.get("detectors_total", 0))
        degraded_detectors = tuple(rt.get("degraded_detectors", ()) or ())
        failed_detectors = tuple(rt.get("failed_detectors", ()) or ())
        stuck_workers = int(rt.get("stuck_detector_workers", 0))
        self_defense_healthy = bool(rt.get("self_defense_healthy", True))

    rt_dict = dict(realtime_health or {})
    if rt_dict.get("definition_freshness") and rt_dict.get("definition_freshness") != "unknown":
        def_freshness = str(rt_dict["definition_freshness"])
    definitions_current = def_freshness == "fresh"

    eff_update_error = last_update_error if last_update_error is not None else rt_dict.get("last_update_error")
    update_healthy = not bool(eff_update_error)
    if eff_update_error:
        reasons.append(f"Definition update failed: {eff_update_error}")

    eff_rem_ready = (
        bool(remediation_ready)
        if remediation_ready is not None
        else bool(rt_dict.get("remediation_ready", True))
    )
    eff_rem_error = remediation_error if remediation_error is not None else rt_dict.get("remediation_error")
    if not eff_rem_ready:
        reasons.append(f"Remediation/quarantine unavailable: {eff_rem_error or 'vault error'}")

    audit = dict(native_audit) if native_audit is not None else query_native_component_audit(engine=engine)
    if rt_dict and native_audit is None:
        # Respect live probe results carried in realtime telemetry if present
        if "native_service_healthy" in rt_dict and not audit.get("service_healthy"):
            audit["service_healthy"] = bool(rt_dict["native_service_healthy"])
        if "native_driver_healthy" in rt_dict and not audit.get("driver_healthy"):
            audit["driver_healthy"] = bool(rt_dict["native_driver_healthy"])
        if "ipc_connected" in rt_dict and not audit.get("ipc_connected"):
            audit["ipc_connected"] = bool(rt_dict["ipc_connected"])
        audit["system_wide_coverage"] = bool(audit["service_healthy"] and audit["driver_healthy"])
        audit["kernel_mode_verified"] = bool(audit["system_wide_coverage"])

    native_service_healthy = bool(audit.get("service_healthy", False))
    native_driver_healthy = bool(audit.get("driver_healthy", False))
    ipc_connected = bool(audit.get("ipc_connected", False))
    system_wide_coverage = bool(native_service_healthy and native_driver_healthy)
    kernel_mode_verified = bool(
        system_wide_coverage or (engine_health.kernel_mode_verified if engine_health else False)
    )

    rt_state = str(rt_dict.get("state", "")) if rt_dict else ""
    if rt_dict:
        reasons.extend(str(r) for r in (rt_dict.get("reasons") or ()) if str(r) not in reasons)

    if rt_dict:
        if rt_state == "stopped":
            state = "stopped"
        elif rt_state == "error" or (engine_health is not None and engine_health.state.value == "failed"):
            state = "error"
        elif (
            rt_state == "degraded"
            or (engine_health is not None and engine_health.state.value == "degraded")
            or not definitions_current
            or not update_healthy
            or not eff_rem_ready
        ):
            state = "degraded"
        else:
            state = "active"
    else:
        if engine_health is not None and engine_health.state.value == "failed":
            state = "error"
        elif (
            (engine_health is not None and engine_health.state.value == "degraded")
            or not definitions_current
            or not update_healthy
            or not eff_rem_ready
        ):
            state = "degraded"
        else:
            state = "active"

    if rt_dict:
        if state == "stopped":
            coverage_scope = "on_demand_only"
        elif system_wide_coverage:
            coverage_scope = "kernel_and_user_mode"
        else:
            coverage_scope = "user_mode_watched_folders"
    else:
        coverage_scope = "kernel_and_user_mode" if system_wide_coverage else "on_demand_only"

    win_status = windows_status
    if win_status is None and include_windows_diagnostics:
        win_status = WindowsSecurityIntegration().query_status(
            sentinel_protection_state=state,
            definitions_current=definitions_current,
            realtime_pipeline_healthy=(state == "active"),
            native_service_healthy=native_service_healthy,
            native_driver_healthy=native_driver_healthy,
        )

    if win_status is not None:
        win_reg_state = win_status.registration_state
        win_reg_confirmed = bool(
            win_status.wmi_visible
            and win_reg_state
            in (
                RegistrationState.REGISTERED_NOT_PRIMARY.value,
                RegistrationState.PRIMARY_CONFIRMED.value,
            )
        )
        primary_av_confirmed = bool(win_status.primary_av_confirmed)
        defender_rt_state = win_status.defender_realtime_state
        defender_active = win_status.defender_realtime_enabled
        os_supported = win_status.os_supported
        os_build = win_status.os_build
        diagnostics.extend(win_status.diagnostics)
        win_dict = win_status.to_dict()
    else:
        os_supported = sys.platform == "win32"
        caps = WindowsIntegrationPolicy().evaluate(
            os_supported=os_supported,
            os_build="",
            product_healthy=(state == "active"),
        )
        win_reg_state = (
            RegistrationState.UNKNOWN.value if os_supported else RegistrationState.NOT_REGISTERED.value
        )
        win_reg_confirmed = False
        primary_av_confirmed = False
        defender_rt_state = "unknown"
        defender_active = None
        os_build = ""
        diagnostics.extend(caps.reasons)
        win_dict = {
            "os_supported": os_supported,
            "os_build": os_build,
            "registration_state": win_reg_state,
            "registration_supported": caps.registration_supported,
            "primary_av_confirmed": False,
            "defender_realtime_state": defender_rt_state,
            "mode": caps.mode,
        }

    diagnostics.extend(audit.get("notes") or ())

    return UnifiedProtectionStatus(
        state=state,
        sentinel_active=(state == "active"),
        degraded=(state in ("degraded", "error")),
        coverage_scope=coverage_scope,
        system_wide_coverage=system_wide_coverage,
        native_service_healthy=native_service_healthy,
        native_driver_healthy=native_driver_healthy,
        ipc_connected=ipc_connected,
        kernel_mode_verified=kernel_mode_verified,
        definitions_current=definitions_current,
        definition_freshness=def_freshness,
        definition_version=def_version,
        update_healthy=update_healthy,
        last_update_error=eff_update_error,
        remediation_ready=eff_rem_ready,
        remediation_error=eff_rem_error,
        detectors_ready=detectors_ready,
        detectors_total=detectors_total,
        degraded_detectors=degraded_detectors,
        failed_detectors=failed_detectors,
        stuck_detector_workers=stuck_workers,
        self_defense_healthy=self_defense_healthy,
        windows_registration_confirmed=win_reg_confirmed,
        windows_registration_state=win_reg_state,
        primary_av_confirmed=primary_av_confirmed,
        defender_realtime_state=defender_rt_state,
        defender_active=defender_active,
        os_supported=os_supported,
        os_build=os_build,
        reasons=tuple(dict.fromkeys(reasons)),
        diagnostics=tuple(dict.fromkeys(diagnostics)),
        realtime=rt_dict,
        native=audit,
        windows=win_dict,
        pipeline_backpressure=get_pipeline_backpressure_metrics(),
    )
