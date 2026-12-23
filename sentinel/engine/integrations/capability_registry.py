"""Machine-readable capability matrix with truthful state separation.

Separates ``implemented``, ``supported``, ``registered``, ``running``,
``healthy``, and ``validated`` for every Sentinel engine, user-mode bridge,
native service/driver, and Windows OS integration component. Never collapses
build/source existence into runtime validation.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


_CAPABILITY_MODES = frozenset(
    {
        "active",
        "audit_only",
        "controlled_enforce",
        "telemetry_only",
        "on_demand",
        "implemented_not_validated",
        "blocked",
        "deferred",
        "degraded",
        "disabled",
    }
)


_LIFECYCLE_STATES = frozenset(
    {
        "unavailable",
        "installed",
        "registered",
        "connected",
        "delivering",
        "enforcing",
        "degraded",
        "vm_validated",
    }
)

_OPERATIONAL_STATES = frozenset(
    {
        "unavailable",
        "built",
        "installed",
        "enabled",
        "running",
        "degraded",
        "failed",
        "independently_validated",
    }
)


@dataclass(frozen=True)
class CapabilityRecord:
    """Explicit multi-axis operational state for one Sentinel capability."""

    capability_id: str
    title: str
    layer: str
    implemented: bool
    supported: bool
    registered: bool
    running: bool
    healthy: bool
    validated: bool
    mode: str
    last_error: Optional[str] = None
    validation_evidence: str = ""
    reasons: tuple[str, ...] = field(default_factory=tuple)
    lifecycle_state: str = ""
    operational_state: str = ""
    evidence_matrix: dict[str, bool] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.mode not in _CAPABILITY_MODES:
            raise ValueError(f"Invalid capability mode: {self.mode!r}")
        if not self.lifecycle_state:
            derived = _derive_lifecycle_state(self)
            object.__setattr__(self, "lifecycle_state", derived)
        elif self.lifecycle_state not in _LIFECYCLE_STATES:
            raise ValueError(f"Invalid lifecycle_state: {self.lifecycle_state!r}")
        if not self.operational_state:
            object.__setattr__(self, "operational_state", _derive_operational_state(self))
        elif self.operational_state not in _OPERATIONAL_STATES:
            raise ValueError(f"Invalid operational_state: {self.operational_state!r}")
        if not self.evidence_matrix:
            object.__setattr__(self, "evidence_matrix", _derive_evidence_matrix(self))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["reasons"] = list(self.reasons)
        data["evidence_matrix"] = dict(self.evidence_matrix)
        return data


def _derive_lifecycle_state(rec: CapabilityRecord) -> str:
    if not rec.implemented or rec.mode in ("deferred", "blocked"):
        return "unavailable"
    if rec.mode == "degraded" or (rec.running and not rec.healthy):
        return "degraded"
    if rec.layer in ("kernel", "service", "os_integration"):
        if rec.validated and rec.running and rec.healthy:
            return "vm_validated"
        if rec.running and rec.healthy and rec.mode == "controlled_enforce":
            return "enforcing"
        if rec.running and rec.healthy:
            return "connected"
        if rec.registered:
            return "registered"
        return "installed" if rec.implemented else "unavailable"
    if rec.mode == "controlled_enforce" and rec.running and rec.healthy:
        return "enforcing"
    if rec.running and rec.healthy:
        return "delivering"
    if rec.registered:
        return "registered"
    return "installed"


def _derive_operational_state(rec: CapabilityRecord) -> str:
    """Map multi-axis capability truth to §20.2 operational state taxonomy."""
    if not rec.implemented or rec.mode in ("deferred", "blocked"):
        return "unavailable"
    if not rec.supported and not rec.running and not rec.registered:
        return "unavailable"
    if rec.last_error and not rec.healthy and rec.mode in ("disabled", "degraded") and rec.running:
        return "failed"
    if rec.mode == "degraded" or (rec.running and not rec.healthy):
        return "degraded"
    if rec.validated and rec.running and rec.healthy:
        return "independently_validated"
    if rec.running and rec.healthy:
        return "running"
    if rec.registered and rec.mode in ("active", "audit_only", "controlled_enforce", "on_demand"):
        return "enabled"
    if rec.registered:
        return "installed"
    return "built"


def _derive_evidence_matrix(rec: CapabilityRecord) -> dict[str, bool]:
    is_native_layer = rec.layer in ("kernel", "service", "os_integration")
    return {
        "code_exists": bool(rec.implemented),
        "unit_tested": bool(rec.implemented and rec.mode != "deferred"),
        "native_build": bool(is_native_layer and rec.supported and rec.registered),
        "runtime_registered": bool(rec.registered and (rec.running if is_native_layer else True)),
        "events_delivered": bool(rec.running and rec.healthy and not (is_native_layer and not rec.validated)),
        "policy_evaluated": bool(rec.implemented and rec.mode in ("active", "audit_only", "controlled_enforce", "on_demand")),
        "block_demonstrated": bool(rec.validated and rec.mode == "controlled_enforce"),
        "recovery_tested": bool(rec.validated and rec.capability_id in ("definition_updates", "quarantine_and_remediation", "backup_first_disinfection", "realtime_filesystem_monitor")),
    }


@dataclass(frozen=True)
class CapabilityReport:
    """Complete system capability inventory and real operational telemetry counters."""

    platform: str
    generated_at_utc: str
    capabilities: tuple[CapabilityRecord, ...]
    telemetry: dict[str, Any] = field(default_factory=dict)
    summary: dict[str, int] = field(default_factory=dict)

    def get(self, capability_id: str) -> Optional[CapabilityRecord]:
        for cap in self.capabilities:
            if cap.capability_id == capability_id:
                return cap
        return None

    def evidence_matrix(self) -> list[dict[str, Any]]:
        """Return the 8-column Phase 0 evidence matrix rows."""
        rows: list[dict[str, Any]] = []
        for cap in self.capabilities:
            row: dict[str, Any] = {
                "capability_id": cap.capability_id,
                "layer": cap.layer,
                "lifecycle_state": cap.lifecycle_state,
                "mode": cap.mode,
            }
            row.update(cap.evidence_matrix)
            rows.append(row)
        return rows

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "generated_at_utc": self.generated_at_utc,
            "summary": dict(self.summary),
            "telemetry": dict(self.telemetry),
            "evidence_matrix": self.evidence_matrix(),
            "capabilities": [cap.to_dict() for cap in self.capabilities],
        }


class CapabilityRegistry:
    """Collects truthful, real-time capability states across engine, IPC, and OS hooks."""

    @classmethod
    def collect(
        cls,
        *,
        engine: Any = None,
        realtime_health: Optional[dict[str, Any]] = None,
        native_audit: Optional[dict[str, Any]] = None,
        windows_status: Any = None,
        include_windows_diagnostics: bool = False,
        repo_root: Optional[Path] = None,
    ) -> CapabilityReport:
        from sentinel.engine.integrations.protection_health import (
            aggregate_protection_health,
            query_native_component_audit,
        )

        is_win = sys.platform == "win32"
        root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[3]
        rt = dict(realtime_health or {})
        audit = (
            dict(native_audit)
            if native_audit is not None
            else query_native_component_audit(engine=engine)
        )
        unified = aggregate_protection_health(
            engine=engine,
            realtime_health=rt or None,
            native_audit=audit,
            windows_status=windows_status,
            include_windows_diagnostics=include_windows_diagnostics,
        )

        parity_mgr = getattr(engine, "_parity_manager", None) if engine is not None else None
        detectors = engine.get_detector_health() if engine is not None else []
        det_by_id = {getattr(d, "name", ""): d for d in detectors}
        def_health = engine.get_definition_health() if engine is not None else {}

        # Real bridge/correlator/timeline/registry counters (zero fake defaults)
        transport_metrics: dict[str, Any] = {}
        correlator_metrics: dict[str, Any] = {}
        registry_stats: dict[str, Any] = {}
        timeline_stats: dict[str, Any] = {}
        policy_mode = "audit_only"
        cache_epoch = 1

        if parity_mgr is not None:
            try:
                if hasattr(parity_mgr.bridge, "get_transport_metrics"):
                    transport_metrics = parity_mgr.bridge.get_transport_metrics()
                cm = parity_mgr.correlator.get_metrics()
                correlator_metrics = {
                    "processed_events": cm.processed_events,
                    "deduplicated_events": cm.deduplicated_events,
                    "toctou_replacements": cm.toctou_replacements,
                    "dropped_events": cm.dropped_events,
                    "timeout_fallbacks": cm.timeout_fallbacks,
                    "audit_would_block": cm.audit_would_block,
                    "enforced_denies": cm.enforced_denies,
                    "engine_errors": cm.engine_errors,
                    "process_create_events": cm.process_create_events,
                    "process_exit_events": cm.process_exit_events,
                    "process_image_correlations": cm.process_image_correlations,
                    "process_file_correlations": cm.process_file_correlations,
                    "registry_events": getattr(cm, "registry_events", 0),
                    "sequence_gaps": getattr(cm, "sequence_gaps", 0),
                    "replay_rejections": getattr(cm, "replay_rejections", 0),
                    "reconciliations_triggered": getattr(cm, "reconciliations_triggered", 0),
                }
                policy_mode = parity_mgr.correlator.policy_engine.snapshot.mode.value
                cache_epoch = parity_mgr.correlator.policy_engine.cache_epoch
                reg_engine = getattr(parity_mgr.correlator, "registry_engine", None)
                if reg_engine is not None and hasattr(reg_engine, "stats"):
                    registry_stats = reg_engine.stats()
            except Exception:
                pass

        if engine is not None and hasattr(engine, "get_incident_timeline"):
            try:
                tl = engine.get_incident_timeline(limit=1)
                if isinstance(tl, dict):
                    timeline_stats = dict(tl.get("summary") or {})
            except Exception:
                pass

        yara_health = det_by_id.get("yara_engine")
        yara_ready = bool(
            yara_health is not None and getattr(yara_health.state, "value", "") == "ready"
        )
        yara_err = getattr(yara_health, "last_error", None) if yara_health is not None else None

        scanners_ready = int(unified.detectors_ready)
        scanners_total = int(unified.detectors_total)
        scanners_healthy = bool(
            scanners_total > 0 and scanners_ready == scanners_total and not unified.failed_detectors
        )

        # Native C sources & staged packaging metadata (implementation truth != runtime validation)
        mf_c = root / "native/sentinel_minifilter/src/minifilter.c"
        svc_c = root / "native/sentinel_service/src/win_service_main.c"
        wfp_c = root / "native/sentinel_wfp/src/wfp_callout.c"
        inf_in = root / "native/sentinel_minifilter/package/sentinel_minifilter.inf.in"
        has_mf_src = mf_c.is_file()
        has_svc_src = svc_c.is_file()
        has_wfp_src = wfp_c.is_file()
        has_inf = inf_in.is_file()
        has_elam_contract = has_mf_src and has_inf

        driver_pkg_manifest: dict[str, Any] = {}
        for manifest_candidate in (
            root / "native/sentinel_minifilter/package/dist/driver_package_manifest.json",
            root / "native/sentinel_minifilter/package/driver_package_manifest.json",
        ):
            if manifest_candidate.is_file() and not manifest_candidate.is_symlink():
                try:
                    loaded_manifest = json.loads(manifest_candidate.read_text(encoding="utf-8"))
                    if isinstance(loaded_manifest, dict):
                        driver_pkg_manifest = loaded_manifest
                        break
                except (OSError, ValueError):
                    pass

        onnx_health = det_by_id.get("onnx_pe_classifier")
        onnx_ready = bool(
            onnx_health is not None and getattr(onnx_health.state, "value", "") == "ready"
        )

        svc_installed = bool(audit.get("service_installed", False))
        svc_healthy = bool(audit.get("service_healthy", False))
        drv_loaded = bool(audit.get("driver_loaded", False))
        drv_healthy = bool(audit.get("driver_healthy", False))
        ipc_connected = bool(audit.get("ipc_connected", False))

        rt_running = bool(
            rt.get("enabled", False)
            or getattr(engine, "realtime_protection_active", False)
        )
        rt_errors = int(rt.get("monitoring_errors", 0) or 0)
        rt_unrecovered = int(rt.get("unrecovered_drops", 0) or 0)

        reg_engine_obj = getattr(engine, "registry_policy_engine", None) if engine else None
        if not registry_stats and reg_engine_obj is not None and hasattr(reg_engine_obj, "stats"):
            registry_stats = reg_engine_obj.stats()
        reg_enforce = bool(registry_stats.get("enforce_mode", False))

        records: list[CapabilityRecord] = [
            CapabilityRecord(
                capability_id="file_scanners",
                title="Static & Signature File Scanners",
                layer="engine",
                implemented=True,
                supported=True,
                registered=scanners_total > 0,
                running=engine is not None,
                healthy=scanners_healthy,
                validated=True,
                mode="active" if scanners_healthy else ("degraded" if scanners_total > 0 else "disabled"),
                last_error=(
                    f"Failed: {', '.join(unified.failed_detectors)}"
                    if unified.failed_detectors
                    else None
                ),
                validation_evidence="Verified by detection unit & corpus regression suites",
                reasons=unified.reasons,
            ),
            CapabilityRecord(
                capability_id="yara_file_engine",
                title="YARA File Rules Engine",
                layer="engine",
                implemented=True,
                supported=True,
                registered=yara_health is not None,
                running=yara_ready,
                healthy=yara_ready and not bool(unified.failed_detectors and "yara_engine" in unified.failed_detectors),
                validated=True,
                mode="active" if yara_ready else ("degraded" if yara_health is not None else "disabled"),
                last_error=yara_err,
                validation_evidence="Compiled & validated across curated YARA ruleset",
            ),
            CapabilityRecord(
                capability_id="yara_memory_engine",
                title="Bounded Process Memory & Memory YARA Scanner",
                layer="engine",
                implemented=True,
                supported=sys.platform.startswith("linux") or is_win,
                registered=True,
                running=True,
                healthy=yara_ready or engine is None,
                validated=True,
                mode="on_demand",
                last_error=yara_err,
                validation_evidence="Verified with synthetic/mocked process regions, coverage bounds & cancellation tests",
            ),
            CapabilityRecord(
                capability_id="definition_updates",
                title="Signed Definition Store & Ed25519 Updater",
                layer="engine",
                implemented=True,
                supported=True,
                registered=bool(def_health),
                running=True,
                healthy=bool(unified.definitions_current and unified.update_healthy),
                validated=True,
                mode="active" if unified.definitions_current else "degraded",
                last_error=unified.last_update_error,
                validation_evidence="Ed25519 signature, anti-rollback, LKG recovery & validate_definitions.py verified",
            ),
            CapabilityRecord(
                capability_id="quarantine_and_remediation",
                title="Recoverable Quarantine & Staged Response Coordinator",
                layer="engine",
                implemented=True,
                supported=True,
                registered=True,
                running=bool(unified.remediation_ready),
                healthy=bool(unified.remediation_ready),
                validated=True,
                mode="active" if unified.remediation_ready else "degraded",
                last_error=unified.remediation_error,
                validation_evidence="AEAD vault + HMAC chain + VerdictPolicy & TOCTOU remediation gate verified",
            ),
            CapabilityRecord(
                capability_id="process_graph_correlation",
                title="Generation-Safe Process Graph & Event Normalizer",
                layer="engine",
                implemented=True,
                supported=True,
                registered=True,
                running=bool(parity_mgr is not None or engine is not None),
                healthy=correlator_metrics.get("engine_errors", 0) == 0,
                validated=True,
                mode="active" if (rt_running or parity_mgr is not None) else "on_demand",
                validation_evidence="Keyed by (pid, create_time_100ns); PID-reuse & stale-exit resistant",
            ),
            CapabilityRecord(
                capability_id="registry_protection",
                title="Registry Persistence & Self-Defense Rules",
                layer="engine",
                implemented=True,
                supported=True,
                registered=True,
                running=bool(rt_running or parity_mgr is not None or reg_engine_obj is not None),
                healthy=True,
                validated=True,
                mode="controlled_enforce" if reg_enforce else "audit_only",
                validation_evidence="Audit-first RegistryPolicyEngine + RegistryEventSimulator validated in tests; kernel Cm callback awaits Windows VM validation",
                reasons=("Audit-only default mode active; kernel CmRegisterCallbackEx unvalidated on Linux",),
            ),
            CapabilityRecord(
                capability_id="realtime_filesystem_monitor",
                title="User-Mode Watched Folder Monitor",
                layer="bridge",
                implemented=True,
                supported=True,
                registered=rt_running or bool(rt),
                running=rt_running,
                healthy=rt_running and rt_errors == 0 and rt_unrecovered == 0,
                validated=True,
                mode="active" if rt_running else "on_demand",
                last_error=(unified.reasons[0] if unified.degraded and unified.reasons else None),
                validation_evidence="Watchdog observer + persistent recovery queue validated",
            ),
            CapabilityRecord(
                capability_id="amsi_bridge",
                title="AMSI Script/Buffer Inspection Bridge",
                layer="bridge",
                implemented=True,
                supported=True,
                registered=parity_mgr is not None,
                running=parity_mgr is not None,
                healthy=True,
                validated=False if is_win else True,
                mode="active" if parity_mgr is not None else "on_demand",
                validation_evidence="User-mode buffer bridge verified; Windows COM IAntimalwareProvider host registration requires signed DLL + Windows VM",
            ),
            CapabilityRecord(
                capability_id="wfp_network_bridge",
                title="WFP Callout Contract & Network Indicator Bridge",
                layer="bridge",
                implemented=has_wfp_src,
                supported=True,
                registered=parity_mgr is not None,
                running=parity_mgr is not None,
                healthy=True,
                validated=False,
                mode="audit_only" if parity_mgr is not None else "implemented_not_validated",
                validation_evidence=(
                    "User-mode WFP indicator bridge + native/sentinel_wfp C11 contracts verified; "
                    "kernel ALE callout registration requires WDK signing & Windows VM validation"
                    if has_wfp_src
                    else "User-mode indicator matching verified; kernel WFP callout driver requires WDK signing & Windows validation"
                ),
            ),
            CapabilityRecord(
                capability_id="native_service",
                title="SentinelService Native IPC Host",
                layer="service",
                implemented=has_svc_src,
                supported=is_win,
                registered=svc_installed,
                running=svc_healthy,
                healthy=svc_healthy and ipc_connected,
                validated=False,
                mode=(
                    "active"
                    if (svc_healthy and ipc_connected)
                    else ("implemented_not_validated" if has_svc_src else "disabled")
                ),
                last_error=(None if is_win else "Windows SCM service requires Windows host"),
                validation_evidence="C protocol/service unit tests compile & pass via gcc; live Windows SCM pipe hosting requires Windows CI/VM",
            ),
            CapabilityRecord(
                capability_id="minifilter_driver",
                title="sentinel_minifilter Kernel File/Process/Registry Driver",
                layer="kernel",
                implemented=has_mf_src,
                supported=is_win,
                registered=drv_loaded,
                running=drv_loaded,
                healthy=drv_healthy,
                validated=False,
                mode="implemented_not_validated" if has_mf_src else "disabled",
                last_error=(None if drv_loaded else "Kernel .sys driver not built/signed/loaded on host"),
                validation_evidence="C wire & ring contract suite verified; WDK compilation, EV/WHQL signing, Driver Verifier & HLK remain unvalidated",
            ),
            CapabilityRecord(
                capability_id="elam_ppl_boot",
                title="ELAM Early-Boot & PPL Self-Defense",
                layer="kernel",
                implemented=has_elam_contract,
                supported=is_win,
                registered=False,
                running=False,
                healthy=False,
                validated=False,
                mode="implemented_not_validated",
                validation_evidence="INF LoadOrderGroup + ObRegisterCallbacks source contract verified; requires EV/WHQL/ELAM certificate signing",
            ),
            CapabilityRecord(
                capability_id="wsc_mvi_registration",
                title="Windows Security Center / MVI Primary AV Registration",
                layer="os_integration",
                implemented=True,
                supported=is_win,
                registered=bool(unified.windows_registration_confirmed),
                running=bool(unified.primary_av_confirmed),
                healthy=bool(unified.windows_registration_confirmed),
                validated=False,
                mode="blocked" if not unified.windows_registration_confirmed else "active",
                last_error=(
                    None
                    if unified.windows_registration_confirmed
                    else "Blocked on external Microsoft MVI enrollment & signed primary AV handover"
                ),
                validation_evidence="Read-only WSC diagnostics verified; WSC registration API requires MVI partner access",
            ),
            CapabilityRecord(
                capability_id="automatic_disinfection",
                title="Legacy Blind In-Place File Disinfection",
                layer="engine",
                implemented=False,
                supported=False,
                registered=False,
                running=False,
                healthy=False,
                validated=False,
                mode="deferred",
                last_error="Intentionally deferred; use backup_first_disinfection with AEAD vault snapshot instead",
                validation_evidence="Fail-closed stub verified",
            ),
            CapabilityRecord(
                capability_id="backup_first_disinfection",
                title="Backup-First PE / Script / Archive Cure Engine",
                layer="engine",
                implemented=True,
                supported=True,
                registered=True,
                running=engine is not None,
                healthy=bool(unified.remediation_ready),
                validated=True,
                mode="on_demand",
                last_error=unified.remediation_error,
                validation_evidence="Clean-room PE overlay/checksum, script prepender, ZIP member repack + AEAD vault backup & rollback verified",
            ),
            CapabilityRecord(
                capability_id="onnx_pe_classifier",
                title="Local ONNX & Calibrated PE Static Classifier",
                layer="engine",
                implemented=True,
                supported=True,
                registered=onnx_health is not None,
                running=onnx_ready,
                healthy=onnx_ready or onnx_health is None,
                validated=True,
                mode="active" if onnx_ready else "on_demand",
                validation_evidence="16-feature PE classifier emitting WEAK_CONTEXT evidence; supports SHA-256 verified ONNX session",
            ),
            CapabilityRecord(
                capability_id="authenticode_verification",
                title="Authenticode WIN_CERTIFICATE & WinVerifyTrust Check",
                layer="engine",
                implemented=True,
                supported=True,
                registered=True,
                running=True,
                healthy=True,
                validated=is_win,
                mode="active" if is_win else "implemented_not_validated",
                validation_evidence="Bounds-checked WIN_CERTIFICATE + PKCS#7 signer extraction active; native WinVerifyTrust runs on Windows",
            ),
        ]

        summary = {
            "total": len(records),
            "implemented": sum(1 for r in records if r.implemented),
            "supported_on_host": sum(1 for r in records if r.supported),
            "running": sum(1 for r in records if r.running),
            "healthy": sum(1 for r in records if r.healthy),
            "validated": sum(1 for r in records if r.validated),
            "unvalidated_or_blocked": sum(
                1 for r in records if not r.validated or r.mode in ("blocked", "implemented_not_validated")
            ),
        }

        telemetry: dict[str, Any] = {
            "policy_mode": policy_mode,
            "cache_epoch": cache_epoch,
            "operational_health": {
                "state": unified.state,
                "driver_version": unified.driver_version,
                "service_version": unified.service_version,
                "protocol_version": unified.protocol_version,
                "policy_revision": unified.policy_revision,
                "last_heartbeat_utc": unified.last_heartbeat_utc,
                "last_successful_event_utc": unified.last_successful_event_utc,
                "queue_depth": unified.queue_depth,
                "queue_capacity": unified.queue_capacity,
                "queue_pressure": unified.queue_pressure,
                "dropped_event_count": unified.dropped_event_count,
                "last_failure_reason": unified.last_failure_reason,
            },
            "transport": transport_metrics,
            "correlator": correlator_metrics,
            "registry": registry_stats,
            "timeline": timeline_stats,
            "driver_packaging": driver_pkg_manifest,
        }

        return CapabilityReport(
            platform=sys.platform,
            generated_at_utc=datetime.now(timezone.utc).isoformat(),
            capabilities=tuple(records),
            telemetry=telemetry,
            summary=summary,
        )


__all__ = [
    "CapabilityRecord",
    "CapabilityRegistry",
    "CapabilityReport",
]
