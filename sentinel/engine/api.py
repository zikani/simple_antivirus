"""Stable, PyQt-independent public Python API for Sentinel Core."""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sentinel.engine.config import EngineConfig
from sentinel.engine.detection.base import Detector
from sentinel.engine.detection.authenticode import AuthenticodeResult, verify_authenticode_file
from sentinel.engine.detection.clamav_engine import ClamAVDetector
from sentinel.engine.detection.document_analyzer import DocumentStaticAnalyzer
from sentinel.engine.detection.elf_analyzer import ELFStaticAnalyzer
from sentinel.engine.detection.hash_engine import HashDetector
from sentinel.engine.detection.heuristic_engine import HeuristicDetector
from sentinel.engine.detection.onnx_classifier import ONNXPEClassifierDetector
from sentinel.engine.detection.script_analyzer import ScriptStaticAnalyzer
from sentinel.engine.detection.signature_engine import SignatureIndicatorDetector
from sentinel.engine.detection.similarity import SimilarityDetector
from sentinel.engine.detection.static_analyzer import PEStaticAnalyzer
from sentinel.engine.detection.yara_engine import YaraDetector
from sentinel.engine.intelligence.auto_updater import AutomatedDefinitionUpdater
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater, UpdateResult
from sentinel.engine.integrations.capability_registry import CapabilityRegistry
from sentinel.engine.integrations.incident_timeline import (
    IncidentTimeline,
    UnifiedResponseCoordinator,
)
from sentinel.engine.integrations.registry_policy import (
    RegistryEventSimulator,
    RegistryPolicyEngine,
)
from sentinel.engine.models import (
    CancellationToken,
    DetectorHealth,
    DetectorHealthState,
    FileScanResult,
    InspectionCompleteness,
    ProgressCallback,
    ProtectionHealth,
    ProtectionState,
    ScanProfile,
    ScanRequest,
    ScanResult,
)
from sentinel.engine.orchestrator import ScanOrchestrator
from sentinel.engine.response.disinfection import (
    CurePreview,
    CureResult,
    DisinfectionEngine,
)
from sentinel.engine.response.quarantine import RecoverableQuarantineService
from sentinel.engine.response.tamper import (
    IntegrityReport,
    ServiceWatchdogMonitor,
    TamperGuard,
    TamperProtectionLock,
)
from sentinel.engine.scanning.archive_scanner import ArchiveScanner
from sentinel.engine.scanning.cache import ScanCache, get_shared_scan_cache
from sentinel.engine.scanning.memory_scanner import (
    DEFAULT_MAX_BYTES_PER_REGION,
    DEFAULT_MAX_REGIONS,
    DEFAULT_TOTAL_MAX_BYTES,
    ProcessMemoryScanResult,
    ProcessRegionReader,
    scan_process_memory as _scan_process_memory,
)
from sentinel.utils.paths import app_data_dir, quarantine_dir, signatures_path


class SentinelEngine:
    """Primary entry point for standalone Python scanning without PyQt6."""

    def __init__(
        self,
        *,
        config: Optional[EngineConfig] = None,
        definition_store: Optional[DefinitionStore] = None,
        cache: Optional[ScanCache] = None,
        detectors: Optional[list[Detector]] = None,
        system_exclusions: Optional[list[Path]] = None,
    ) -> None:
        self.config = config or EngineConfig()
        if definition_store is not None:
            self.definition_store = definition_store
        else:
            default_db = app_data_dir() / "core_definitions.db"
            seed = signatures_path()
            self.definition_store = DefinitionStore(
                default_db, json_seed_path=seed if seed.exists() else None
            )

        self.cache = cache or get_shared_scan_cache()
        if detectors is None:
            detectors = [
                HashDetector(self.definition_store),
                YaraDetector(self.definition_store),
                SignatureIndicatorDetector(self.definition_store),
                HeuristicDetector(self.definition_store),
                PEStaticAnalyzer(),
                SimilarityDetector(self.definition_store),
                ELFStaticAnalyzer(),
                DocumentStaticAnalyzer(),
                ScriptStaticAnalyzer(),
                ClamAVDetector(),
                ONNXPEClassifierDetector(),
            ]

        if system_exclusions is None:
            data_dir = app_data_dir()
            system_exclusions = [
                quarantine_dir(),
                data_dir / "sentinel.db",
                data_dir / "signatures.db",
                data_dir / "core_definitions.db",
                data_dir / "scan_cache.db",
                data_dir / "definitions_lkg",
            ]

        self.tamper_lock = TamperProtectionLock(
            self.definition_store.db_path.parent / "tamper_lock.json"
        )
        self.watchdog = ServiceWatchdogMonitor()
        self.watchdog.register_service("sentinel_engine")

        self.orchestrator = ScanOrchestrator(
            config=self.config,
            definition_store=self.definition_store,
            detectors=detectors,
            cache=self.cache,
            archive_scanner=ArchiveScanner(),
            system_exclusions=system_exclusions,
        )

        self._parity_lock = threading.Lock()
        self._parity_manager: Optional[Any] = None
        self._realtime_active = False
        self.registry_policy_engine = RegistryPolicyEngine(enforce_mode=False)
        self.incident_timeline = IncidentTimeline(max_entries=1024)
        self.response_coordinator = UnifiedResponseCoordinator(timeline=self.incident_timeline)

    @classmethod
    def default(
        cls,
        *,
        definitions_db_path: Optional[Path] = None,
        cache: Optional[ScanCache] = None,
    ) -> "SentinelEngine":
        """Construct a ready-to-use SentinelEngine with standard detectors and limits."""
        store = None
        if definitions_db_path is not None:
            seed = signatures_path()
            store = DefinitionStore(
                definitions_db_path, json_seed_path=seed if seed.exists() else None
            )
        return cls(definition_store=store, cache=cache)

    def register_detector(self, detector: Detector) -> None:
        """Register an additional custom detector module dynamically."""
        self.orchestrator.register_detector(detector)

    def remove_detector(self, name_or_id: str) -> bool:
        """Remove a detector module by name or detector_id."""
        return self.orchestrator.remove_detector(name_or_id)

    def get_detector_health(self) -> list[DetectorHealth]:
        """Return health status and execution metrics for all registered detectors."""
        return self.orchestrator.get_detector_health()

    def get_detector_inventory(self) -> list[dict[str, Any]]:
        """Return structured detector/plugin inventory with trust tiers, budgets, and isolation metadata."""
        return self.orchestrator.get_detector_inventory()

    def get_executor_telemetry(self) -> dict[str, Any]:
        """Return bounded detector executor queue, hung-detector, and stuck-worker telemetry."""
        return self.orchestrator.get_executor_telemetry()

    def shutdown(self, *, join_timeout: float = 0.5) -> dict[str, Any]:
        """Clean up registered detectors, kernel-bridge workers, and internal worker pools."""
        self.stop_realtime_protection()
        mgr = self._parity_manager
        if mgr is not None:
            try:
                mgr.correlator.close()
            except Exception:
                pass
        return self.orchestrator.shutdown(join_timeout=join_timeout)

    # ------------------------------------------------------------------
    # Windows kernel/service real-time protection bridge (K1-K5 parity)
    # ------------------------------------------------------------------
    def _get_parity_manager(self) -> Any:
        """Lazily construct the Windows Defender-parity manager and IPC correlator.

        Imports are deferred because ``windows_events`` imports ``SentinelEngine``
        from this module; a top-level import would be circular.
        """
        with self._parity_lock:
            if self._parity_manager is None:
                from sentinel.engine.integrations.windows_events import (
                    WindowsDefenderParityManager,
                    WindowsEventCorrelator,
                )
                from sentinel.engine.integrations.windows_service import (
                    Win32NamedPipeTransport,
                    WindowsServiceBridge,
                )

                transport = Win32NamedPipeTransport() if sys.platform == "win32" else None
                bridge = WindowsServiceBridge(transport=transport)
                correlator = WindowsEventCorrelator(bridge, self)
                self._parity_manager = WindowsDefenderParityManager(
                    self, bridge=bridge, correlator=correlator
                )
            return self._parity_manager

    @property
    def realtime_protection_active(self) -> bool:
        """True while the kernel/service event correlator worker is running."""
        return self._realtime_active

    def start_realtime_protection(self) -> dict[str, object]:
        """Connect to SentinelService (\\\\.\\pipe\\SentinelCoreIPC) and drain kernel events.

        Returns a status dict; ``service_running`` is False when the native service
        or minifilter is not installed/running — the engine still exposes the
        user-mode AMSI/WFP/Ob-Cm parity bridges regardless.
        """
        mgr = self._get_parity_manager()
        mgr.bridge.start()
        mgr.correlator.start_background_worker()
        self._realtime_active = True
        health = mgr.bridge.get_health()
        return {
            "realtime_active": True,
            "service_running": health.service_running,
            "driver_connected": health.driver_connected,
            "engine_connected": health.engine_connected,
            "policy_mode": health.policy_mode.value,
        }

    def stop_realtime_protection(self) -> None:
        """Stop the correlator worker and disconnect the native service transport."""
        mgr = self._parity_manager
        if mgr is None:
            self._realtime_active = False
            return
        try:
            mgr.correlator.stop_background_worker()
        finally:
            mgr.bridge.stop()
            self._realtime_active = False

    def get_defender_parity_status(self) -> dict[str, object]:
        """Return live K1-K5 Defender-parity telemetry (ELAM, service, AMSI, WFP, Ob/Cm)."""
        return self._get_parity_manager().parity_status()

    def get_wfp_status(self) -> dict[str, Any]:
        """Return live WFP callout bridge status, rules, and counters."""
        return self._get_parity_manager().wfp.status()

    def upsert_wfp_rule(
        self,
        *,
        match_type: str,
        value: str | int,
        enabled: bool = True,
        rule_id: Optional[int] = None,
        label: str = "",
    ) -> dict[str, Any]:
        """Add or update a WFP indicator rule (port, IPv4, or IPv6) in the bridge."""
        rule = self._get_parity_manager().wfp.upsert_rule(
            match_type=match_type,
            value=value,
            enabled=enabled,
            rule_id=rule_id,
            label=label,
        )
        return rule

    def remove_wfp_rule(self, rule_id: int) -> bool:
        """Remove a WFP indicator rule by numeric ID."""
        return self._get_parity_manager().wfp.remove_rule(rule_id)

    def emergency_revert_wfp_audit(self) -> dict[str, Any]:
        """Force the WFP bridge back into audit_only mode immediately."""
        status = self._get_parity_manager().wfp.emergency_revert_audit()
        self.incident_timeline.append(
            event_id=f"wfp-audit-{status['emergency_reverts']}",
            event_type="wfp_emergency_audit",
            severity="warning",
            verdict="clean",
            stage="observe",
            target="SentinelWfp",
            process_image="sentinel_engine",
            reason_code="wfp_emergency_revert_audit",
            explanation="WFP network bridge reverted to audit_only mode.",
            policy_version=int(status["policy_version"]),
            metadata={"emergency_reverts": status["emergency_reverts"]},
        )
        return status

    def get_capabilities(
        self, *, include_windows_diagnostics: bool = False
    ) -> dict[str, Any]:
        """Return the machine-readable Sentinel capability matrix with truthful state axes."""
        return CapabilityRegistry.collect(
            engine=self,
            include_windows_diagnostics=include_windows_diagnostics,
        ).to_dict()

    def get_incident_timeline(
        self,
        *,
        limit: int = 100,
        severity: Optional[str] = None,
        stage: Optional[str] = None,
        event_type: Optional[str] = None,
    ) -> dict[str, Any]:
        """Query the bounded structured incident timeline."""
        return {
            "summary": self.incident_timeline.summary(),
            "events": [
                e.to_dict()
                for e in self.incident_timeline.query(
                    limit=limit,
                    severity=severity,
                    stage=stage,
                    event_type=event_type,
                )
            ],
        }

    def evaluate_registry_event(
        self,
        *,
        key_path: str,
        operation: str = "set_value",
        value_name: str = "",
        value_data: str = "",
        process_name: str = "",
        hive: str = "",
        prior_value_data: Optional[str] = None,
    ) -> dict[str, Any]:
        """Evaluate a registry operation through the audit-first policy engine and record timeline."""
        reg_decision = self.registry_policy_engine.evaluate(
            key_path=key_path,
            operation=operation,
            value_name=value_name,
            value_data=value_data,
            process_name=process_name,
            hive=hive,
            prior_value_data=prior_value_data,
        )
        staged = self.response_coordinator.handle_registry_decision(
            reg_decision,
            process_image=process_name or "unknown",
        )
        return {
            "decision": reg_decision.to_dict(),
            "response": staged.to_dict(),
        }

    def simulate_registry_audit(self) -> dict[str, Any]:
        """Run benign and malicious registry test workloads in audit mode."""
        return RegistryEventSimulator(self.registry_policy_engine).simulate_batch()

    def get_registry_rollback_snapshots(self) -> list[dict[str, Any]]:
        """List captured reversible registry rollback snapshots."""
        return [s.to_dict() for s in self.registry_policy_engine.list_rollback_snapshots()]

    def get_registry_operation_contracts(self) -> list[dict[str, Any]]:
        """Return the machine-readable CmRegisterCallbackEx operation contract table."""
        from sentinel.engine.integrations.registry_policy import get_registry_operation_contracts

        return get_registry_operation_contracts()

    def get_filesystem_operation_contracts(self) -> list[dict[str, Any]]:
        """Return the machine-readable minifilter / file-system operation contract matrix."""
        from sentinel.engine.integrations.filesystem_policy import get_filesystem_operation_contracts

        return get_filesystem_operation_contracts()

    def rollback_registry_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        """Mark a captured registry rollback snapshot as restored and record an audit entry."""
        snap = self.registry_policy_engine.mark_snapshot_restored(snapshot_id)
        if snap is None:
            return {"restored": False, "snapshot_id": snapshot_id, "reason": "Snapshot not found"}
        self.incident_timeline.append(
            event_id=f"regrab-{snap.snapshot_id}",
            event_type="registry_rollback",
            severity="info",
            verdict="clean",
            stage="observe",
            target=snap.key_path,
            process_image="sentinel_engine",
            reason_code="registry_snapshot_restored",
            explanation=(
                f"Restored registry snapshot {snap.snapshot_id} "
                f"(value={snap.value_name or '(default)'}, prior={snap.prior_value_data!r})"
            ),
            policy_version=self.registry_policy_engine.policy_version,
            remediation_id=snap.snapshot_id,
            metadata=snap.to_dict(),
        )
        return {"restored": True, "snapshot": snap.to_dict()}

    def get_process_graph_snapshot(self, *, include_exited: bool = True) -> dict[str, Any]:
        """Return live/exited process generations and evaluated multi-stage behavioral chains."""
        mgr = self._parity_manager
        if mgr is None:
            return {
                "initialized": False,
                "active_count": 0,
                "exited_count": 0,
                "active": [],
                "exited": [],
                "behavioral_chains": [],
            }
        graph = mgr.correlator.process_graph
        active = [node.to_dict() for node in graph.active_snapshot()]
        exited = [node.to_dict() for node in graph.exited_snapshot()] if include_exited else []
        chains = graph.evaluate_all_chains()
        return {
            "initialized": True,
            "active_count": len(active),
            "exited_count": len(exited),
            "active": active,
            "exited": exited,
            "behavioral_chains": chains,
        }

    def clear_cache(self) -> int:
        """Clear the underlying shared scan cache."""
        return self.cache.clear()

    def get_cache_stats(self) -> dict[str, int]:
        """Return cache operational statistics (entries, hits, misses, stores, corruption_recoveries)."""
        return self.cache.stats()

    def reload_definitions(self) -> int:
        """Thread-safely reload definition-backed detectors and invalidate cached clean verdicts."""
        self.definition_store.clear_caches()
        self.orchestrator.reload_detectors()
        return self.clear_cache()

    def sync_baseline_definitions(
        self, json_path: Optional[Path] = None, *, force: bool = False
    ) -> bool:
        """Sync core definitions from the local verified JSON baseline and reload detectors."""
        src = json_path or signatures_path()
        updated = self.definition_store.sync_from_json_baseline(src, force=force)
        if updated or force:
            self.reload_definitions()
        return updated

    def update_definitions_from_file(
        self,
        manifest_path: Path,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        trusted_keys: Optional[dict[str, Ed25519PublicKey]] = None,
        revoked_key_ids: Optional[set[str]] = None,
        hmac_secret: Optional[bytes] = None,
        allow_rollback: bool = False,
    ) -> UpdateResult:
        """Verify and apply a signed local manifest file, then hot-reload detectors & clear cache."""
        updater = DefinitionUpdater(
            self.definition_store,
            public_key=public_key,
            trusted_keys=trusted_keys,
            revoked_key_ids=revoked_key_ids,
            hmac_secret=hmac_secret,
            backup_dir=self.definition_store.db_path.parent / "definitions_lkg",
        )
        result = updater.apply_manifest_file(Path(manifest_path), allow_rollback=allow_rollback)
        self.reload_definitions()
        return result

    def update_definitions_from_url(
        self,
        url: str,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        trusted_keys: Optional[dict[str, Ed25519PublicKey]] = None,
        revoked_key_ids: Optional[set[str]] = None,
        hmac_secret: Optional[bytes] = None,
        allow_rollback: bool = False,
        timeout: float = 15.0,
    ) -> UpdateResult:
        """Fetch, cryptographically verify, and apply a remote HTTPS manifest, then reload."""
        updater = DefinitionUpdater(
            self.definition_store,
            public_key=public_key,
            trusted_keys=trusted_keys,
            revoked_key_ids=revoked_key_ids,
            hmac_secret=hmac_secret,
            backup_dir=self.definition_store.db_path.parent / "definitions_lkg",
        )
        result = updater.fetch_and_apply(
            url, allow_rollback=allow_rollback, timeout=timeout
        )
        self.reload_definitions()
        return result

    def verify_update_manifest(
        self,
        manifest_path: Path,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        trusted_keys: Optional[dict[str, Ed25519PublicKey]] = None,
        revoked_key_ids: Optional[set[str]] = None,
        hmac_secret: Optional[bytes] = None,
        allow_rollback: bool = False,
    ) -> dict[str, object]:
        """Verify a local signed manifest file without modifying the active database."""
        updater = DefinitionUpdater(
            self.definition_store,
            public_key=public_key,
            trusted_keys=trusted_keys,
            revoked_key_ids=revoked_key_ids,
            hmac_secret=hmac_secret,
            backup_dir=self.definition_store.db_path.parent / "definitions_lkg",
        )
        return updater.verify_manifest_file(Path(manifest_path), allow_rollback=allow_rollback)

    def get_update_history(self, limit: int = 20) -> list[dict[str, str]]:
        """Return recent definition update and revocation audit events."""
        return self.definition_store.get_update_history(limit=limit)

    def create_auto_updater(
        self,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        trusted_keys: Optional[dict[str, Ed25519PublicKey]] = None,
        revoked_key_ids: Optional[set[str]] = None,
        hmac_secret: Optional[bytes] = None,
        feed_url: Optional[str] = None,
        local_manifest_dir: Optional[Path] = None,
        interval_seconds: float = 3600.0,
    ) -> AutomatedDefinitionUpdater:
        """Construct a background/on-demand AutomatedDefinitionUpdater wired to reload_definitions."""
        return AutomatedDefinitionUpdater(
            self.definition_store,
            public_key=public_key,
            trusted_keys=trusted_keys,
            revoked_key_ids=revoked_key_ids,
            hmac_secret=hmac_secret,
            feed_url=feed_url,
            local_manifest_dir=local_manifest_dir,
            backup_dir=self.definition_store.db_path.parent / "definitions_lkg",
            interval_seconds=interval_seconds,
            on_updated=lambda _res: self.reload_definitions(),
        )

    def get_definition_health(self, *, max_age_days: int = 30) -> dict[str, object]:
        """Return feed freshness and lifecycle health statistics for authoritative definitions."""
        return self.definition_store.health_report(max_age_days=max_age_days)

    def audit_definitions(self) -> dict[str, object]:
        """Run integrity, expiry, revocation, and provenance quality checks across stored definitions."""
        return self.definition_store.quality_audit()

    def get_protection_health(
        self,
        *,
        behavioral_summary: Optional[dict[str, object]] = None,
        kernel_verified: bool = False,
        defender_parity: Optional[dict[str, object]] = None,
        max_age_days: int = 30,
    ) -> ProtectionHealth:
        """Aggregate detector states, definition freshness, self-defense, and telemetry into one status."""
        detectors = self.get_detector_health()
        degraded = [d.name for d in detectors if d.state == DetectorHealthState.DEGRADED]
        failed = [d.name for d in detectors if d.state == DetectorHealthState.FAILED]
        ready_count = sum(1 for d in detectors if d.state == DetectorHealthState.READY)

        def_health = self.get_definition_health(max_age_days=max_age_days)
        freshness = str(def_health.get("freshness", "empty"))
        cache_stats = self.get_cache_stats()
        self.watchdog.heartbeat("sentinel_engine")
        watchdog_ok, watchdog_issues = self.watchdog.check_health()

        reasons: list[str] = []
        state = ProtectionState.ACTIVE
        if not detectors or ready_count == 0 or freshness == "empty":
            state = ProtectionState.FAILED
            if not detectors or ready_count == 0:
                reasons.append("No ready detectors registered")
            if freshness == "empty":
                reasons.append("Definition database is empty")
        else:
            if failed:
                reasons.append(f"Failed detector(s): {', '.join(failed)}")
                state = ProtectionState.DEGRADED
            if degraded:
                reasons.append(f"Degraded detector(s): {', '.join(degraded)}")
                state = ProtectionState.DEGRADED
            if freshness != "fresh":
                reasons.append(f"Definitions freshness is {freshness}")
                state = ProtectionState.DEGRADED
            if isinstance(behavioral_summary, dict) and behavioral_summary.get("degraded"):
                reasons.append("Behavioral monitor telemetry degraded")
                state = ProtectionState.DEGRADED
            if not watchdog_ok:
                reasons.extend(watchdog_issues)
                state = ProtectionState.DEGRADED

        live_parity = defender_parity
        if live_parity is None and self._parity_manager is not None:
            try:
                # Cheap local/remote bridge health only — the full parity_status()
                # path runs PowerShell WSC queries and must not block status polls.
                health = self._parity_manager.bridge.get_health()
                live_parity = {
                    "service_running": health.service_running,
                    "driver_connected": health.driver_connected,
                    "engine_connected": health.engine_connected,
                }
            except Exception:
                live_parity = None
        if not kernel_verified and isinstance(live_parity, dict):
            kernel_verified = bool(live_parity.get("driver_connected"))

        parity_mode = "user_mode_bridge"
        if isinstance(live_parity, dict) and live_parity.get("mode"):
            parity_mode = str(live_parity["mode"])
        elif kernel_verified:
            parity_mode = "kernel_minifilter_enforced"

        exec_tel = self.get_executor_telemetry()
        stuck_workers = int(exec_tel.get("stuck_workers", 0) or 0)
        if stuck_workers > 0 and state != ProtectionState.FAILED:
            reasons.append(f"{stuck_workers} detector worker thread(s) stuck")
            state = ProtectionState.DEGRADED

        return ProtectionHealth(
            state=state,
            engine_version=self.config.engine_version,
            definition_version=str(def_health.get("version", "0.0.0")),
            definition_freshness=freshness,
            detectors_ready=ready_count,
            detectors_total=len(detectors),
            degraded_detectors=degraded,
            failed_detectors=failed,
            reasons=reasons,
            cache_entries=int(cache_stats.get("entries", 0)),
            kernel_mode_verified=bool(kernel_verified),
            tamper_protection_enabled=self.tamper_lock.is_enabled,
            self_defense_healthy=watchdog_ok,
            defender_parity_mode=parity_mode,
            stuck_detector_workers=stuck_workers,
        )

    def get_self_defense_status(self) -> dict[str, object]:
        """Return tamper lock, watchdog heartbeat, and integrity status."""
        self.watchdog.heartbeat("sentinel_engine")
        report = self.verify_integrity(repair=False)
        return {
            "healthy": report.healthy,
            "issues": list(report.issues),
            "tamper_lock": self.tamper_lock.status(),
            "watchdog": self.watchdog.status(),
        }

    def restore_definitions_lkg(self) -> bool:
        """Restore the last-known-good definition database snapshot and reload detectors."""
        updater = DefinitionUpdater(
            self.definition_store,
            backup_dir=self.definition_store.db_path.parent / "definitions_lkg",
        )
        restored = updater.restore_last_known_good()
        if restored:
            self.reload_definitions()
        return restored

    def scan(
        self,
        request: ScanRequest,
        *,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> ScanResult:
        """Execute a single-file, directory, or multi-root scan."""
        return self.orchestrator.scan(request, progress_callback=progress_callback)

    def scan_buffer(
        self,
        data: bytes,
        *,
        filename: str = "buffer.bin",
        source: str = "memory",
        yara_enabled: bool = True,
        behavioral_enabled: bool = True,
        heuristic_sensitivity: str = "medium",
        detector_timeout_seconds: float = 5.0,
        extra: Optional[dict[str, Any]] = None,
        cancellation_token: Optional[CancellationToken] = None,
    ) -> FileScanResult:
        """Inspect an in-memory buffer (AMSI stream, IPC payload, or extracted buffer)."""
        return self.orchestrator.scan_buffer(
            data,
            filename=filename,
            source=source,
            yara_enabled=yara_enabled,
            behavioral_enabled=behavioral_enabled,
            heuristic_sensitivity=heuristic_sensitivity,
            detector_timeout_seconds=detector_timeout_seconds,
            extra=extra,
            cancellation_token=cancellation_token,
        )

    def scan_process_memory(
        self,
        pid: int,
        *,
        max_regions: int = DEFAULT_MAX_REGIONS,
        max_bytes_per_region: int = DEFAULT_MAX_BYTES_PER_REGION,
        total_max_bytes: int = DEFAULT_TOTAL_MAX_BYTES,
        include_readonly: bool = False,
        yara_enabled: bool = True,
        behavioral_enabled: bool = True,
        heuristic_sensitivity: str = "medium",
        detector_timeout_seconds: float = 5.0,
        region_reader: Optional[ProcessRegionReader] = None,
        cancellation_token: Optional[CancellationToken] = None,
        create_time_100ns: Optional[int] = None,
        process_image: str = "",
    ) -> ProcessMemoryScanResult:
        """Inspect bounded live process memory regions through active detectors."""
        res = _scan_process_memory(
            pid,
            self.scan_buffer,
            max_regions=max_regions,
            max_bytes_per_region=max_bytes_per_region,
            total_max_bytes=total_max_bytes,
            include_readonly=include_readonly,
            yara_enabled=yara_enabled,
            behavioral_enabled=behavioral_enabled,
            heuristic_sensitivity=heuristic_sensitivity,
            detector_timeout_seconds=detector_timeout_seconds,
            region_reader=region_reader,
            cancellation_token=cancellation_token,
            create_time_100ns=create_time_100ns,
            process_image=process_image,
        )
        gen = (
            (int(res.pid), int(res.create_time_100ns))
            if res.create_time_100ns is not None
            else None
        )
        from sentinel.engine.integrations.event_normalizer import EventNormalizer

        norm_ev = EventNormalizer.from_memory_scan(res)
        self.response_coordinator.handle_memory_scan(
            res,
            event_id=norm_ev.event_id,
            process_generation=gen,
            process_image=res.process_image,
        )
        return res

    def get_unified_protection_status(
        self,
        *,
        realtime_health: Optional[dict[str, Any]] = None,
        include_windows_diagnostics: bool = False,
    ) -> Any:
        """Return the unified protection and OS integration health snapshot."""
        from sentinel.engine.integrations.protection_health import aggregate_protection_health

        return aggregate_protection_health(
            engine=self,
            realtime_health=realtime_health,
            include_windows_diagnostics=include_windows_diagnostics,
        )

    def create_remediation_coordinator(
        self,
        *,
        vault_dir: Optional[Path] = None,
        audit_db_path: Optional[Path] = None,
    ) -> Any:
        """Build a formal RemediationCoordinator with quarantine, delete, and rollback."""
        from sentinel.engine.response.audit import ResponseAuditLog
        from sentinel.engine.response.quarantine import RecoverableQuarantineService
        from sentinel.engine.response.remediation import RemediationCoordinator

        resolved_vault = Path(vault_dir) if vault_dir else quarantine_dir()
        q_svc = RecoverableQuarantineService(resolved_vault)
        audit = (
            ResponseAuditLog(Path(audit_db_path))
            if audit_db_path is not None
            else q_svc.audit
        )
        return RemediationCoordinator(
            q_svc,
            audit_log=audit,
            registry_policy_engine=self.registry_policy_engine,
        )

    def bind_remediation_coordinator(
        self,
        *,
        vault_dir: Optional[Path] = None,
        audit_db_path: Optional[Path] = None,
        auto_quarantine_malicious: bool = False,
        enforce_mode: bool = False,
    ) -> Any:
        """Bind a live RemediationCoordinator onto this engine's UnifiedResponseCoordinator."""
        coordinator = self.create_remediation_coordinator(
            vault_dir=vault_dir,
            audit_db_path=audit_db_path,
        )
        self.response_coordinator.remediation = coordinator
        self.response_coordinator.auto_quarantine_malicious = bool(auto_quarantine_malicious)
        self.response_coordinator.enforce_mode = bool(enforce_mode)
        return coordinator

    def create_usb_monitor(
        self,
        *,
        auto_scan_on_connect: bool = True,
        poll_interval_seconds: float = 2.0,
        block_badusb_hid: bool = True,
        on_event: Optional[object] = None,
    ):
        """Construct a USBMassStorageDaemon bound to this engine for removable drive auto-scanning."""
        from sentinel.engine.scanning.usb_monitor import USBMassStorageDaemon, USBScanPolicy

        policy = USBScanPolicy(
            auto_scan_on_connect=auto_scan_on_connect,
            poll_interval_seconds=poll_interval_seconds,
            block_badusb_hid=block_badusb_hid,
        )
        return USBMassStorageDaemon(
            self,
            policy=policy,
            on_event=on_event if callable(on_event) else None,
        )

    def scan_file(
        self,
        path: Path | str,
        *,
        profile: ScanProfile = ScanProfile.CUSTOM,
        use_cache: bool = True,
        yara_enabled: bool = True,
        scan_archives: bool = True,
        detector_timeout_seconds: float = 5.0,
    ) -> FileScanResult:
        """Convenience helper to scan a single file and receive its FileScanResult."""
        req = ScanRequest(
            target=Path(path),
            profile=profile,
            use_cache=use_cache,
            yara_enabled=yara_enabled,
            scan_archives=scan_archives,
            detector_timeout_seconds=detector_timeout_seconds,
            max_workers=1,
        )
        res = self.scan(req)
        if res.files:
            return res.files[0]
        raise FileNotFoundError(f"Scan produced no result for {path}")

    def verify_integrity(
        self,
        *,
        quarantine_service: object = None,
        policy_path: Optional[Path] = None,
        repair: bool = False,
    ) -> IntegrityReport:
        """Verify security integrity across definitions, vault, audit log, and policy."""
        from sentinel.engine.response.quarantine import RecoverableQuarantineService

        q_svc = (
            quarantine_service
            if isinstance(quarantine_service, RecoverableQuarantineService)
            else None
        )
        guard = TamperGuard(
            definition_store=self.definition_store,
            quarantine_service=q_svc,
            policy_path=policy_path,
            lkg_dir=self.definition_store.db_path.parent / "definitions_lkg",
            tamper_lock=self.tamper_lock,
            watchdog=self.watchdog,
        )
        report = guard.verify(repair=repair)
        if report.repaired_components and "definitions_store" in report.repaired_components:
            self.reload_definitions()
        return report

    def create_behavioral_monitor(
        self,
        *,
        watched_startup_dirs: Optional[list[Path]] = None,
        poll_interval_seconds: float = 3.0,
    ):
        """Construct a standalone BehavioralMonitorEngine seeded with definition network ports."""
        from sentinel.engine.behavioral.engine import BehavioralMonitorEngine

        ports: list[int] = []
        for raw_port in self.definition_store.get_indicators("suspicious_network_ports"):
            try:
                ports.append(int(raw_port))
            except ValueError:
                continue
        return BehavioralMonitorEngine(
            suspicious_ports=ports or None,
            watched_startup_dirs=watched_startup_dirs,
            poll_interval_seconds=poll_interval_seconds,
        )

    def create_disinfection_engine(
        self,
        *,
        vault_dir: Optional[Path] = None,
        audit_db_path: Optional[Path] = None,
    ) -> DisinfectionEngine:
        """Construct a vault-backed backup-first DisinfectionEngine."""
        from sentinel.engine.response.audit import ResponseAuditLog

        resolved_vault = Path(vault_dir) if vault_dir else quarantine_dir()
        q_svc = RecoverableQuarantineService(resolved_vault)
        audit = (
            ResponseAuditLog(Path(audit_db_path))
            if audit_db_path is not None
            else q_svc.audit
        )
        return DisinfectionEngine(q_svc, audit_log=audit)

    def preview_cure(
        self,
        path: Path | str,
        *,
        target_member: Optional[str] = None,
        vault_dir: Optional[Path] = None,
    ) -> Optional[CurePreview]:
        """Preview whether a safe clean-room PE/script/ZIP cure applies to ``path``."""
        disinf = self.create_disinfection_engine(vault_dir=vault_dir)
        return disinf.preview_cure(Path(path), target_member=target_member)

    def cure_file(
        self,
        path: Path | str,
        *,
        reason: str = "Backup-first disinfection",
        target_member: Optional[str] = None,
        vault_dir: Optional[Path] = None,
        rescan: bool = True,
    ) -> CureResult:
        """Snapshot ``path`` to the AEAD vault, apply clean-room cure, and re-scan gate before replacing."""
        disinf = self.create_disinfection_engine(vault_dir=vault_dir)

        def _rescan_clean(candidate: Path) -> bool:
            res = self.scan_file(candidate, use_cache=False, scan_archives=True)
            if not res.inspection_complete:
                return False
            return res.verdict.value not in ("malicious", "suspicious", "test_artifact")

        return disinf.cure_file(
            Path(path),
            reason=reason,
            target_member=target_member,
            rescan_callback=_rescan_clean if rescan else None,
        )

    def rollback_cure(
        self,
        pre_cure_entry_id: str,
        *,
        overwrite: bool = True,
        vault_dir: Optional[Path] = None,
    ) -> Path:
        """Restore the pre-cure AEAD vault snapshot back to its original path."""
        disinf = self.create_disinfection_engine(vault_dir=vault_dir)
        return disinf.rollback_cure(pre_cure_entry_id, overwrite=overwrite)

    def verify_authenticode(self, path: Path | str) -> AuthenticodeResult:
        """Inspect WIN_CERTIFICATE/PKCS#7 and run WinVerifyTrust on Windows hosts."""
        return verify_authenticode_file(Path(path))

    def get_support_diagnostics(
        self,
        *,
        settings_snapshot: Optional[dict[str, Any]] = None,
        quarantine_summary: Optional[dict[str, Any]] = None,
        timeline_limit: int = 25,
        include_windows_diagnostics: bool = False,
        redact: bool = True,
    ) -> dict[str, Any]:
        """Collect structured support diagnostics with secrets, personal paths, and content redacted by default."""
        from sentinel.engine.diagnostics import collect_support_diagnostics

        return collect_support_diagnostics(
            self,
            settings_snapshot=settings_snapshot,
            quarantine_summary=quarantine_summary,
            timeline_limit=timeline_limit,
            include_windows_diagnostics=include_windows_diagnostics,
            redact=redact,
        )

    def export_support_diagnostics(
        self,
        output_path: Path | str,
        *,
        settings_snapshot: Optional[dict[str, Any]] = None,
        quarantine_summary: Optional[dict[str, Any]] = None,
        timeline_limit: int = 25,
        include_windows_diagnostics: bool = False,
        redact: bool = True,
    ) -> dict[str, Any]:
        """Atomically export a redacted JSON support diagnostics bundle to disk."""
        from sentinel.engine.diagnostics import export_support_diagnostics

        return export_support_diagnostics(
            output_path,
            self,
            settings_snapshot=settings_snapshot,
            quarantine_summary=quarantine_summary,
            timeline_limit=timeline_limit,
            include_windows_diagnostics=include_windows_diagnostics,
            redact=redact,
        )


__all__ = [
    "AuthenticodeResult",
    "AutomatedDefinitionUpdater",
    "CancellationToken",
    "CurePreview",
    "CureResult",
    "DetectorHealth",
    "DetectorHealthState",
    "DisinfectionEngine",
    "EngineConfig",
    "FileScanResult",
    "InspectionCompleteness",
    "IntegrityReport",
    "ProcessMemoryScanResult",
    "ProgressCallback",
    "ProtectionHealth",
    "ProtectionState",
    "ScanProfile",
    "ScanRequest",
    "ScanResult",
    "SentinelEngine",
    "UpdateResult",
]
