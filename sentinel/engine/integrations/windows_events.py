"""Windows kernel/service event correlation, TOCTOU identity revalidation, and policy evaluation.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import os
import queue
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.event_normalizer import (
    EventNormalizer,
    IdentityConfidence,
    NormalizedEventType,
    SequenceTracker,
)
from sentinel.engine.integrations.incident_timeline import (
    IncidentTimeline,
    UnifiedResponseCoordinator,
)
from sentinel.engine.integrations.process_graph import ProcessGraph, ProcessNode
from sentinel.engine.integrations.registry_policy import (
    RegistryPolicyEngine,
    RegistryRuleAction,
)
from sentinel.engine.integrations.windows_service import (
    AMSIScanBridge,
    AMSIScanResult,
    DriverMessage,
    ELAMBootStatusVerifier,
    EventFlag,
    FileIdentity,
    PolicyMode,
    PolicySnapshot,
    StatusCode,
    TimeoutFallback,
    WFPNetworkMonitorBridge,
    WindowsServiceBridge,
)
from sentinel.engine.models import FileOutcome, FileScanResult, Verdict


class EventAction(str, Enum):
    ALLOW = "allow"
    AUDIT_LOG = "audit_log"
    REQUEST_ANALYSIS = "request_analysis"
    DENY = "deny"


_KERNEL_ACTION_ALLOW = 0
_KERNEL_ACTION_AUDIT_LOG = 1
_KERNEL_ACTION_DENY = 2
_KERNEL_ACTION_BY_EVENT = {
    EventAction.ALLOW: _KERNEL_ACTION_ALLOW,
    EventAction.AUDIT_LOG: _KERNEL_ACTION_AUDIT_LOG,
    EventAction.REQUEST_ANALYSIS: _KERNEL_ACTION_ALLOW,
    EventAction.DENY: _KERNEL_ACTION_DENY,
}


@dataclass(frozen=True)
class PolicyCacheEntry:
    identity_key: tuple[str, int, str, int, int]
    action: EventAction
    verdict: Verdict
    policy_version: int
    expires_at_monotonic: float


@dataclass
class CorrelatorMetrics:
    processed_events: int = 0
    deduplicated_events: int = 0
    toctou_replacements: int = 0
    dropped_events: int = 0
    timeout_fallbacks: int = 0
    audit_would_block: int = 0
    enforced_denies: int = 0
    engine_errors: int = 0
    image_load_events: int = 0
    process_protect_events: int = 0
    network_connect_events: int = 0
    amsi_buffer_scans: int = 0
    process_create_events: int = 0
    process_exit_events: int = 0
    process_image_correlations: int = 0
    process_file_correlations: int = 0
    registry_events: int = 0
    sequence_gaps: int = 0
    replay_rejections: int = 0
    reconciliations_triggered: int = 0
    cache_epochs_bumped: int = 0
    behavior_chains_detected: int = 0
    outcomes_by_status: dict[str, int] = field(default_factory=dict)

    def record_outcome(self, outcome: FileOutcome) -> None:
        key = outcome.value
        self.outcomes_by_status[key] = self.outcomes_by_status.get(key, 0) + 1


@dataclass(frozen=True)
class ProcessInstance:
    """A PID plus kernel process-create timestamp; PID alone is never an identity."""

    process_id: int
    create_time_100ns: int
    image_path: str
    parent_process_id: int
    first_seen_utc_ns: int
    last_seen_utc_ns: int
    image_loads: tuple[str, ...] = ()
    file_events: tuple[str, ...] = ()


class ProcessIdentityTracker:
    """Bounded process-instance registry backed by ProcessGraph (generation-keyed)."""

    def __init__(
        self, *, max_processes: int = 4096, max_image_loads: int = 64,
        max_file_events: int = 64,
    ) -> None:
        self.max_processes = max(1, int(max_processes))
        self.max_image_loads = max(1, int(max_image_loads))
        self.max_file_events = max(1, int(max_file_events))
        self._lock = threading.RLock()
        self.graph = ProcessGraph(
            max_active=self.max_processes,
            max_exited=max(64, self.max_processes // 2),
            max_events_per_node=max(self.max_image_loads, self.max_file_events),
        )

    @staticmethod
    def _valid_pid(value: object) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 0xFFFFFFFF

    @staticmethod
    def _valid_create_time(value: object) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0

    def _to_instance(self, node: ProcessNode) -> ProcessInstance:
        return ProcessInstance(
            process_id=node.process_id,
            create_time_100ns=node.create_time_100ns,
            image_path=node.image_path,
            parent_process_id=node.parent_process_id,
            first_seen_utc_ns=node.first_seen_utc_ns,
            last_seen_utc_ns=node.last_seen_utc_ns,
            image_loads=node.image_loads[-self.max_image_loads:],
            file_events=node.file_events[-self.max_file_events:],
        )

    def process_create(
        self, *, process_id: int, create_time_100ns: int, image_path: str,
        parent_process_id: int = 0, timestamp_utc_ns: Optional[int] = None,
        parent_create_time_100ns: Optional[int] = None,
        signer_status: str = "unknown",
        signer_name: str = "",
    ) -> ProcessInstance:
        with self._lock:
            node = self.graph.record_create(
                process_id=process_id,
                create_time_100ns=create_time_100ns,
                image_path=image_path,
                parent_process_id=parent_process_id,
                parent_create_time_100ns=parent_create_time_100ns,
                timestamp_utc_ns=timestamp_utc_ns,
                signer_status=signer_status,
                signer_name=signer_name,
                identity_confidence=IdentityConfidence.KERNEL_VERIFIED,
            )
            return self._to_instance(node)

    def image_load(
        self, *, process_id: int, image_path: str,
        create_time_100ns: Optional[int] = None, timestamp_utc_ns: Optional[int] = None,
    ) -> Optional[ProcessInstance]:
        if not self._valid_pid(process_id) or not isinstance(image_path, str) or not image_path:
            return None
        with self._lock:
            node = self.graph.attach_image_load(
                process_id=process_id,
                image_path=image_path,
                create_time_100ns=create_time_100ns,
                timestamp_utc_ns=timestamp_utc_ns,
            )
            return self._to_instance(node) if node is not None else None

    def file_event(
        self, *, process_id: int, create_time_100ns: int, image_path: str,
        timestamp_utc_ns: Optional[int] = None,
    ) -> Optional[ProcessInstance]:
        """Attach file activity only to the exact active PID generation."""
        if (
            not self._valid_pid(process_id)
            or not self._valid_create_time(create_time_100ns)
            or not isinstance(image_path, str)
            or not image_path
            or "\x00" in image_path
        ):
            return None
        if timestamp_utc_ns is not None and (
            not isinstance(timestamp_utc_ns, int)
            or isinstance(timestamp_utc_ns, bool)
            or timestamp_utc_ns <= 0
        ):
            return None
        with self._lock:
            node = self.graph.attach_file_event(
                process_id=process_id,
                create_time_100ns=create_time_100ns,
                path=image_path,
                timestamp_utc_ns=timestamp_utc_ns,
            )
            return self._to_instance(node) if node is not None else None

    def process_exit(self, *, process_id: int, create_time_100ns: int) -> bool:
        with self._lock:
            return self.graph.record_exit(
                process_id=process_id, create_time_100ns=create_time_100ns
            )

    def get(self, process_id: int) -> Optional[ProcessInstance]:
        with self._lock:
            node = self.graph.get_active(process_id)
            return self._to_instance(node) if node is not None else None

    def snapshot(self) -> tuple[ProcessInstance, ...]:
        with self._lock:
            return tuple(self._to_instance(n) for n in self.graph.active_snapshot())


@dataclass(frozen=True)
class EventProcessingRecord:
    request_id: str
    correlation_id: str
    path: str
    outcome: FileOutcome
    verdict: Verdict
    policy_action: EventAction
    policy_mode: PolicyMode
    timed_out: bool
    toctou_revalidated: bool
    identity_changed: bool
    reason: str
    status_code: StatusCode
    scan_result: Optional[FileScanResult] = None


class WindowsPolicyEngine:
    """Versioned, deadline-bounded decision engine with short-lived identity-keyed cache."""

    def __init__(self, snapshot: Optional[PolicySnapshot] = None) -> None:
        self._lock = threading.Lock()
        self._snapshot = snapshot or PolicySnapshot(policy_version=1).signed()
        self._cache: dict[tuple[str, int, str, int, int], PolicyCacheEntry] = {}
        self._cache_epoch: int = 1
        self._last_invalidation_reason: str = ""

    @property
    def cache_epoch(self) -> int:
        with self._lock:
            return self._cache_epoch

    def bump_cache_epoch(self, *, reason: str = "definition_reload") -> int:
        """Invalidate all cached policy verdicts on USN journal wrap or definition updates."""
        with self._lock:
            self._cache.clear()
            self._cache_epoch += 1
            self._last_invalidation_reason = reason
            return self._cache_epoch

    @property
    def snapshot(self) -> PolicySnapshot:
        with self._lock:
            return self._snapshot

    def update_snapshot(self, snapshot: PolicySnapshot) -> None:
        with self._lock:
            if snapshot.policy_version < self._snapshot.policy_version:
                raise ValueError("Policy rollback rejected")
            if snapshot.policy_version != self._snapshot.policy_version:
                self._cache.clear()
                self._cache_epoch += 1
                self._last_invalidation_reason = "policy_version_upgrade"
            self._snapshot = snapshot

    def is_path_excluded(self, path: str) -> bool:
        norm = path.lower().replace("/", "\\")
        with self._lock:
            prefixes = self._snapshot.excluded_prefixes
        for prefix in prefixes:
            if norm.startswith(prefix.lower().replace("/", "\\")):
                return True
        return False

    @staticmethod
    def _identity_key(identity: FileIdentity) -> tuple[str, int, str, int, int]:
        return (
            identity.path,
            identity.volume_serial,
            identity.file_id,
            identity.size_bytes,
            identity.mtime_ns,
        )

    def lookup_cached(self, identity: FileIdentity) -> Optional[PolicyCacheEntry]:
        key = self._identity_key(identity)
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            if entry.policy_version != self._snapshot.policy_version or now > entry.expires_at_monotonic:
                self._cache.pop(key, None)
                return None
            return entry

    def evaluate_verdict(
        self,
        identity: FileIdentity,
        verdict: Verdict,
        *,
        sha256: Optional[str] = None,
    ) -> tuple[EventAction, bool]:
        """Evaluate action strictly respecting policy mode and known-malicious boundary.

        Returns `(action, audit_would_block)`.
        """
        with self._lock:
            snap = self._snapshot

        if sha256 and sha256.lower() in snap.allowed_sha256:
            action = EventAction.ALLOW
            self._store_cache(identity, action, Verdict.CLEAN, snap)
            return action, False

        is_known_malicious = verdict == Verdict.MALICIOUS or (
            sha256 is not None and sha256.lower() in snap.blocked_sha256
        )

        if snap.mode == PolicyMode.TELEMETRY_ONLY:
            return EventAction.ALLOW, False

        if snap.mode == PolicyMode.AUDIT_ONLY:
            if is_known_malicious:
                self._store_cache(identity, EventAction.AUDIT_LOG, verdict, snap)
                return EventAction.AUDIT_LOG, True
            action = (
                EventAction.AUDIT_LOG
                if verdict == Verdict.SUSPICIOUS
                else EventAction.ALLOW
            )
            self._store_cache(identity, action, verdict, snap)
            return action, False

        # CONTROLLED_ENFORCE: enforce_known_malicious_only == True is guaranteed by schema.
        if is_known_malicious:
            self._store_cache(identity, EventAction.DENY, Verdict.MALICIOUS, snap)
            return EventAction.DENY, False

        if verdict == Verdict.SUSPICIOUS:
            self._store_cache(identity, EventAction.REQUEST_ANALYSIS, verdict, snap)
            return EventAction.REQUEST_ANALYSIS, False

        self._store_cache(identity, EventAction.ALLOW, verdict, snap)
        return EventAction.ALLOW, False

    def fallback_on_timeout(self) -> EventAction:
        with self._lock:
            fallback = self._snapshot.timeout_fallback
        if fallback == TimeoutFallback.AUDIT_AND_QUEUE:
            return EventAction.AUDIT_LOG
        return EventAction.ALLOW

    def _store_cache(
        self,
        identity: FileIdentity,
        action: EventAction,
        verdict: Verdict,
        snap: PolicySnapshot,
    ) -> None:
        key = self._identity_key(identity)
        with self._lock:
            if len(self._cache) >= 1024:
                self._cache.clear()
            self._cache[key] = PolicyCacheEntry(
                identity_key=key,
                action=action,
                verdict=verdict,
                policy_version=snap.policy_version,
                expires_at_monotonic=time.monotonic() + float(snap.cache_ttl_seconds),
            )


class WindowsEventCorrelator:
    """Headless bridge pulling service IPC events through TOCTOU revalidation into SentinelEngine."""

    def __init__(
        self,
        bridge: WindowsServiceBridge,
        engine: SentinelEngine,
        *,
        policy_engine: Optional[WindowsPolicyEngine] = None,
        registry_engine: Optional[RegistryPolicyEngine] = None,
        response_coordinator: Optional[UnifiedResponseCoordinator] = None,
        queue_maxsize: int = 256,
        coalesce_window_seconds: float = 0.75,
        scan_timeout_seconds: Optional[float] = None,
        wfp_bridge: Optional[WFPNetworkMonitorBridge] = None,
    ) -> None:
        self.bridge = bridge
        self.engine = engine
        self.policy_engine = policy_engine or WindowsPolicyEngine(bridge.active_policy)
        shared_reg = getattr(engine, "registry_policy_engine", None)
        self.registry_engine = (
            registry_engine
            or (shared_reg if isinstance(shared_reg, RegistryPolicyEngine) else None)
            or RegistryPolicyEngine(enforce_mode=False)
        )
        shared_timeline = getattr(engine, "incident_timeline", None)
        shared_resp = getattr(engine, "response_coordinator", None)
        self.response_coordinator = (
            response_coordinator
            or (shared_resp if isinstance(shared_resp, UnifiedResponseCoordinator) else None)
            or UnifiedResponseCoordinator(
                timeline=shared_timeline if isinstance(shared_timeline, IncidentTimeline) else None
            )
        )
        self.timeline = self.response_coordinator.timeline
        self.wfp = wfp_bridge or WFPNetworkMonitorBridge(getattr(engine, "definition_store", None))
        self.coalesce_window_seconds = max(0.0, float(coalesce_window_seconds))
        self.scan_timeout_seconds = scan_timeout_seconds

        self._lock = threading.Lock()
        self._local_queue: queue.Queue[DriverMessage] = queue.Queue(maxsize=max(1, queue_maxsize))
        self._recent_events: dict[tuple[str, str, int, int], float] = {}
        self._correlation_history: dict[str, list[str]] = {}
        self._metrics = CorrelatorMetrics()
        self.sequence_tracker = SequenceTracker()
        self.process_tracker = ProcessIdentityTracker()
        self.process_graph = self.process_tracker.graph
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sentinel-win-evt")
        self._worker_stop = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

    def _emit_behavior_chains(
        self,
        proc_gen: Optional[tuple[int, int]],
        proc_img: str,
    ) -> int:
        if proc_gen is None:
            return 0
        chains = self.process_graph.evaluate_behavioral_chains(proc_gen[0], proc_gen[1])
        emitted = 0
        for chain in chains:
            decision = self.response_coordinator.handle_behavior_chain(
                chain,
                process_generation=proc_gen,
                process_image=proc_img,
            )
            if not decision.deduplicated:
                emitted += 1
        if emitted:
            with self._lock:
                self._metrics.behavior_chains_detected += emitted
        return emitted

    def close(self) -> None:
        self.stop_background_worker()
        self._executor.shutdown(wait=True)

    def start_background_worker(self) -> None:
        with self._lock:
            if self._worker_thread is not None and self._worker_thread.is_alive():
                return
            self._worker_stop.clear()
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name="sentinel-correlator-worker",
                daemon=True,
            )
            self._worker_thread.start()
            self.bridge.set_engine_connected(True)

    def stop_background_worker(self) -> None:
        self._worker_stop.set()
        thread = self._worker_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._worker_thread = None
        self.bridge.set_engine_connected(False)

    def _worker_loop(self) -> None:
        while not self._worker_stop.is_set():
            did_work = False
            msg = self.bridge.pop_event()
            if msg is not None:
                self.process_message(msg)
                did_work = True
            if not did_work:
                time.sleep(0.01)

    def get_metrics(self) -> CorrelatorMetrics:
        transport_stats = (
            self.bridge.get_transport_metrics()
            if hasattr(self.bridge, "get_transport_metrics")
            else {}
        )
        with self._lock:
            return CorrelatorMetrics(
                processed_events=self._metrics.processed_events,
                deduplicated_events=self._metrics.deduplicated_events,
                toctou_replacements=self._metrics.toctou_replacements,
                dropped_events=self._metrics.dropped_events,
                timeout_fallbacks=self._metrics.timeout_fallbacks,
                audit_would_block=self._metrics.audit_would_block,
                enforced_denies=self._metrics.enforced_denies,
                engine_errors=self._metrics.engine_errors,
                image_load_events=self._metrics.image_load_events,
                process_protect_events=self._metrics.process_protect_events,
                network_connect_events=self._metrics.network_connect_events,
                amsi_buffer_scans=self._metrics.amsi_buffer_scans,
                process_create_events=self._metrics.process_create_events,
                process_exit_events=self._metrics.process_exit_events,
                process_image_correlations=self._metrics.process_image_correlations,
                process_file_correlations=self._metrics.process_file_correlations,
                registry_events=self._metrics.registry_events,
                sequence_gaps=max(
                    int(transport_stats.get("sequence_gaps", 0) or 0),
                    int(self._metrics.sequence_gaps),
                ),
                replay_rejections=max(
                    int(transport_stats.get("replay_rejections", 0) or 0),
                    int(self._metrics.replay_rejections),
                ),
                reconciliations_triggered=max(
                    int(transport_stats.get("reconciliations_triggered", 0) or 0),
                    int(self._metrics.reconciliations_triggered),
                ),
                cache_epochs_bumped=self._metrics.cache_epochs_bumped,
                behavior_chains_detected=self._metrics.behavior_chains_detected,
                outcomes_by_status=dict(self._metrics.outcomes_by_status),
            )

    def reconcile_event_stream(self, expected_next_sequence: Optional[int] = None) -> dict[str, int | None]:
        """Record a stream reconciliation point after reconnect or event loss."""
        stats = self.sequence_tracker.reconcile(expected_next_sequence)
        with self._lock:
            self._metrics.reconciliations_triggered = int(stats["reconciliations"])
            self._metrics.sequence_gaps = max(self._metrics.sequence_gaps, int(stats["gaps"]))
            self._metrics.replay_rejections = max(self._metrics.replay_rejections, int(stats["replays"]))
        return stats

    def get_correlated_paths(self, correlation_id: str) -> list[str]:
        with self._lock:
            return list(self._correlation_history.get(correlation_id, []))

    def enqueue_from_bridge(self) -> int:
        """Pull queued messages from bridge into bounded local queue with explicit drop count."""
        pulled = 0
        while True:
            msg = self.bridge.pop_event()
            if msg is None:
                break
            try:
                self._local_queue.put_nowait(msg)
                pulled += 1
            except queue.Full:
                self.sequence_tracker.record_drop(1)
                with self._lock:
                    self._metrics.dropped_events += 1
        return pulled

    def drain_all(self) -> list[EventProcessingRecord]:
        """Pull all pending events from bridge/local queue and process deterministically."""
        self.enqueue_from_bridge()
        results: list[EventProcessingRecord] = []
        while True:
            try:
                msg = self._local_queue.get_nowait()
            except queue.Empty:
                break
            results.append(self.process_message(msg))
        return results

    def _should_coalesce(self, identity: FileIdentity) -> bool:
        if self.coalesce_window_seconds <= 0.0:
            return False
        key = (identity.path, identity.file_id, identity.size_bytes, identity.mtime_ns)
        now = time.monotonic()
        with self._lock:
            if len(self._recent_events) >= 2048:
                self._recent_events.clear()
            last_seen = self._recent_events.get(key)
            self._recent_events[key] = now
            if last_seen is not None and (now - last_seen) < self.coalesce_window_seconds:
                return True
        return False

    def _revalidate_disk_identity(
        self, expected: FileIdentity
    ) -> tuple[Optional[FileIdentity], FileOutcome, bool, str]:
        """Revalidate file presence, type, and live stat attributes to defeat TOCTOU races."""
        target = Path(expected.path)
        if expected.is_ads:
            return None, FileOutcome.UNSUPPORTED, False, "Alternate Data Stream requires native inspection"

        try:
            st = os.lstat(target)
        except FileNotFoundError:
            return None, FileOutcome.INACCESSIBLE, False, "File vanished before inspection"
        except PermissionError as exc:
            return None, FileOutcome.INACCESSIBLE, False, f"Permission denied: {exc}"
        except OSError as exc:
            return None, FileOutcome.ERROR, False, f"Stat failure: {exc}"

        if stat.S_ISLNK(st.st_mode) or expected.is_reparse_point:
            return None, FileOutcome.SKIPPED, False, "Reparse point / symlink skipped safely"
        if not stat.S_ISREG(st.st_mode):
            return None, FileOutcome.SKIPPED, False, "Non-regular filesystem object skipped"

        live_file_id = f"{st.st_ino:016x}" if st.st_ino else expected.file_id
        live_vol = int(st.st_dev) if st.st_dev else expected.volume_serial
        changed = (
            int(st.st_size) != expected.size_bytes
            or int(st.st_mtime_ns) != expected.mtime_ns
            or (st.st_ino != 0 and live_file_id != expected.file_id)
        )
        live = FileIdentity(
            path=str(target),
            volume_serial=live_vol,
            file_id=live_file_id,
            size_bytes=int(st.st_size),
            mtime_ns=int(st.st_mtime_ns),
            is_reparse_point=False,
            is_ads=False,
        )
        return live, FileOutcome.CLEAN, changed, ""

    def ingest_process_event(self, event: dict[str, object]) -> Optional[ProcessInstance]:
        """Apply a validated process lifecycle/image event supplied by the native service."""
        kind = event.get("process_event")
        process_id = event.get("process_id")
        create_time = event.get("create_time_100ns")
        timestamp = event.get("timestamp_utc_ns")
        if kind == "create":
            if (
                not isinstance(create_time, int)
                or isinstance(create_time, bool)
                or not isinstance(event.get("image_path"), str)
            ):
                return None
            try:
                raw_signer_status = event.get("signer_status")
                signer_status = raw_signer_status if isinstance(raw_signer_status, str) else "unknown"
                raw_signer_name = event.get("signer_name")
                signer_name = raw_signer_name if isinstance(raw_signer_name, str) else ""
                instance = self.process_tracker.process_create(
                    process_id=process_id,  # type: ignore[arg-type]
                    create_time_100ns=create_time,
                    image_path=event["image_path"],  # type: ignore[arg-type]
                    parent_process_id=event.get("parent_process_id", 0),  # type: ignore[arg-type]
                    timestamp_utc_ns=timestamp if isinstance(timestamp, int) else None,
                    signer_status=signer_status,
                    signer_name=signer_name,
                )
            except (TypeError, ValueError):
                return None
            with self._lock:
                self._metrics.process_create_events += 1
            return instance
        if kind == "image_load":
            if not isinstance(event.get("image_path"), str):
                return None
            instance = self.process_tracker.image_load(
                process_id=process_id,  # type: ignore[arg-type]
                image_path=event["image_path"],  # type: ignore[arg-type]
                create_time_100ns=create_time if isinstance(create_time, int) else None,
                timestamp_utc_ns=timestamp if isinstance(timestamp, int) else None,
            )
            if instance is not None:
                with self._lock:
                    self._metrics.process_image_correlations += 1
            return instance
        if kind == "exit":
            if not isinstance(create_time, int):
                return None
            removed = self.process_tracker.process_exit(
                process_id=process_id,  # type: ignore[arg-type]
                create_time_100ns=create_time,
            )
            if removed:
                with self._lock:
                    self._metrics.process_exit_events += 1
            return None
        return None

    def process_message(self, msg: DriverMessage) -> EventProcessingRecord:
        self.policy_engine.update_snapshot(self.bridge.active_policy)
        identity = msg.file_identity
        mode = self.policy_engine.snapshot.mode
        normalized = EventNormalizer.from_driver_message(msg)
        seq_status = self.sequence_tracker.record(normalized.sequence)
        if seq_status == "gap":
            with self._lock:
                self._metrics.sequence_gaps += 1
        elif seq_status == "replay":
            with self._lock:
                self._metrics.replay_rejections += 1
        proc_gen = normalized.process.generation_key()
        proc_img = normalized.process.image_path

        process_event = msg.payload.get("process_event")
        if isinstance(process_event, dict):
            self.ingest_process_event(process_event)

        process_context = msg.payload.get("process_context")
        if isinstance(process_context, dict) and identity is not None and normalized.event_type != NormalizedEventType.REGISTRY_OP:
            correlated = self.process_tracker.file_event(
                process_id=process_context.get("process_id"),  # type: ignore[arg-type]
                create_time_100ns=process_context.get("create_time_100ns"),  # type: ignore[arg-type]
                image_path=identity.path,
                timestamp_utc_ns=msg.timestamp_utc_ns,
            )
            if correlated is not None:
                with self._lock:
                    self._metrics.process_file_correlations += 1

        with self._lock:
            if msg.flags & int(EventFlag.IMAGE_LOAD):
                self._metrics.image_load_events += 1
            if msg.flags & int(EventFlag.PROCESS_PROTECT):
                self._metrics.process_protect_events += 1
            if msg.flags & int(EventFlag.NETWORK_CONNECT):
                self._metrics.network_connect_events += 1
            if msg.flags & int(EventFlag.AMSI_BUFFER):
                self._metrics.amsi_buffer_scans += 1

        if normalized.event_type == NormalizedEventType.REGISTRY_OP:
            reg_key = normalized.target.path_or_key
            proc_node: Optional[ProcessNode] = None
            if proc_gen is not None:
                proc_node = self.process_graph.get_by_generation(
                    proc_gen[0], proc_gen[1], include_exited=False
                )
                self.process_graph.attach_registry_event(
                    process_id=proc_gen[0],
                    create_time_100ns=proc_gen[1],
                    key_path=reg_key,
                    timestamp_utc_ns=msg.timestamp_utc_ns,
                )
            effective_proc_name = (
                proc_node.image_path
                if (proc_node is not None and proc_node.image_path and proc_node.image_path != "unknown")
                else (proc_img if proc_img != "unknown" else "")
            )
            effective_signer_status = proc_node.signer_status if proc_node is not None else "unknown"
            effective_signer_name = proc_node.signer_name if proc_node is not None else ""
            prior_val = normalized.attributes.get("prior_value_data")
            if prior_val is None and isinstance(normalized.attributes.get("registry_event"), dict):
                prior_val = normalized.attributes["registry_event"].get("prior_value_data")
            reg_decision = self.registry_engine.evaluate(
                key_path=reg_key,
                operation=normalized.target.registry_operation or "set_value",
                value_name=normalized.target.value_name,
                value_data=normalized.target.value_data,
                process_name=effective_proc_name,
                signer_status=effective_signer_status,
                signer_name=effective_signer_name,
                hive=normalized.target.registry_hive,
                prior_value_data=(str(prior_val) if prior_val is not None else None),
                value_type=normalized.target.registry_value_type,
                security_descriptor=normalized.target.registry_security_descriptor,
                new_key_path=normalized.target.registry_new_key_path,
                normalized_event_id=normalized.event_id,
            )
            self.response_coordinator.handle_registry_decision(
                reg_decision,
                event_id=normalized.event_id,
                process_generation=proc_gen,
                process_image=proc_img,
            )
            self._emit_behavior_chains(proc_gen, proc_img)
            if reg_decision.effective_action == RegistryRuleAction.BLOCK:
                pol_action = EventAction.DENY
                outcome = FileOutcome.SUSPICIOUS
                verdict = Verdict.SUSPICIOUS
            elif reg_decision.matched and reg_decision.effective_action != RegistryRuleAction.ALLOW:
                pol_action = EventAction.AUDIT_LOG
                outcome = FileOutcome.SUSPICIOUS
                verdict = Verdict.SUSPICIOUS
            else:
                pol_action = EventAction.ALLOW
                outcome = FileOutcome.CLEAN
                verdict = Verdict.CLEAN
            with self._lock:
                self._metrics.processed_events += 1
                self._metrics.registry_events += 1
                if reg_decision.audit_would_block:
                    self._metrics.audit_would_block += 1
                if pol_action == EventAction.DENY:
                    self._metrics.enforced_denies += 1
                self._metrics.record_outcome(outcome)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=reg_key,
                outcome=outcome,
                verdict=verdict,
                policy_action=pol_action,
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=False,
                identity_changed=False,
                reason=reg_decision.explanation,
                status_code=StatusCode.OK,
            )

        if normalized.event_type == NormalizedEventType.NETWORK_CONNECT:
            remote_addr = normalized.target.remote_addr or ""
            remote_host = normalized.target.remote_host or ""
            remote_port = int(normalized.target.remote_port or 0)
            outbound = True if normalized.target.outbound is None else bool(normalized.target.outbound)
            endpoint_label = f"{remote_host or remote_addr or normalized.target.path_or_key}:{remote_port}"
            if proc_gen is not None:
                self.process_graph.attach_network_event(
                    process_id=proc_gen[0],
                    create_time_100ns=proc_gen[1],
                    endpoint=endpoint_label,
                    timestamp_utc_ns=msg.timestamp_utc_ns,
                )
            enforce_net = mode == PolicyMode.CONTROLLED_ENFORCE
            attr_conf = str(normalized.process.identity_confidence.value)
            wfp_dec = self.wfp.evaluate_connection(
                process_id=(proc_gen[0] if proc_gen is not None else int(normalized.process.process_id or 0)),
                remote_addr=remote_addr,
                remote_port=remote_port,
                remote_host=remote_host,
                outbound=outbound,
                enforce=enforce_net,
                create_time_100ns=(proc_gen[1] if proc_gen is not None else normalized.process.create_time_100ns),
                attribution_confidence=attr_conf,
                require_strong_attribution=True,
            )
            net_resp = self.response_coordinator.handle_network_event(
                wfp_dec,
                event_id=normalized.event_id,
                process_generation=proc_gen,
                process_image=proc_img,
                enforce=enforce_net,
            )
            flagged = net_resp.verdict != "clean"
            if not wfp_dec.allowed:
                pol_action = EventAction.DENY
                outcome = FileOutcome.SUSPICIOUS
                verdict = Verdict.SUSPICIOUS
            elif flagged:
                pol_action = EventAction.AUDIT_LOG
                outcome = FileOutcome.SUSPICIOUS
                verdict = Verdict.SUSPICIOUS
            else:
                pol_action = EventAction.ALLOW
                outcome = FileOutcome.CLEAN
                verdict = Verdict.CLEAN
            self._emit_behavior_chains(proc_gen, proc_img)
            with self._lock:
                self._metrics.processed_events += 1
                if flagged and wfp_dec.allowed and mode == PolicyMode.AUDIT_ONLY:
                    self._metrics.audit_would_block += 1
                if pol_action == EventAction.DENY:
                    self._metrics.enforced_denies += 1
                self._metrics.record_outcome(outcome)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=endpoint_label,
                outcome=outcome,
                verdict=verdict,
                policy_action=pol_action,
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=False,
                identity_changed=False,
                reason=wfp_dec.reason,
                status_code=StatusCode.OK,
            )

        if identity is None:
            with self._lock:
                self._metrics.processed_events += 1
                self._metrics.record_outcome(FileOutcome.SKIPPED)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path="",
                outcome=FileOutcome.SKIPPED,
                verdict=Verdict.UNKNOWN,
                policy_action=EventAction.ALLOW,
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=False,
                identity_changed=False,
                reason="Control message without file_identity",
                status_code=StatusCode.OK,
            )

        with self._lock:
            paths = self._correlation_history.setdefault(msg.correlation_id, [])
            if identity.path not in paths:
                paths.append(identity.path)

        if self.policy_engine.is_path_excluded(identity.path):
            with self._lock:
                self._metrics.processed_events += 1
                self._metrics.record_outcome(FileOutcome.SKIPPED)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=identity.path,
                outcome=FileOutcome.SKIPPED,
                verdict=Verdict.CLEAN,
                policy_action=EventAction.ALLOW,
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=False,
                identity_changed=False,
                reason="Excluded by policy prefix",
                status_code=StatusCode.OK,
            )

        live_identity, pre_outcome, changed_pre, pre_reason = self._revalidate_disk_identity(identity)
        if live_identity is None:
            with self._lock:
                self._metrics.processed_events += 1
                self._metrics.record_outcome(pre_outcome)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=identity.path,
                outcome=pre_outcome,
                verdict=Verdict.UNKNOWN,
                policy_action=EventAction.ALLOW,
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=True,
                identity_changed=changed_pre,
                reason=pre_reason,
                status_code=StatusCode.OK,
            )

        if not changed_pre and self._should_coalesce(live_identity):
            with self._lock:
                self._metrics.deduplicated_events += 1
                self._metrics.record_outcome(FileOutcome.SKIPPED)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=live_identity.path,
                outcome=FileOutcome.SKIPPED,
                verdict=Verdict.UNKNOWN,
                policy_action=EventAction.ALLOW,
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=True,
                identity_changed=False,
                reason="Coalesced duplicate identical event within window",
                status_code=StatusCode.OK,
            )

        if changed_pre:
            with self._lock:
                self._metrics.toctou_replacements += 1

        use_cache = not changed_pre
        timeout_sec = self.scan_timeout_seconds

        try:
            if timeout_sec is not None:
                future = self._executor.submit(
                    self.engine.scan_file, live_identity.path, use_cache=use_cache
                )
                scan_res = future.result(timeout=timeout_sec)
            else:
                scan_res = self.engine.scan_file(live_identity.path, use_cache=use_cache)
        except FutureTimeoutError:
            fallback_action = self.policy_engine.fallback_on_timeout()
            self.bridge.record_timeout_fallback()
            with self._lock:
                self._metrics.processed_events += 1
                self._metrics.timeout_fallbacks += 1
                self._metrics.record_outcome(FileOutcome.ERROR)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=live_identity.path,
                outcome=FileOutcome.ERROR,
                verdict=Verdict.UNKNOWN,
                policy_action=fallback_action,
                policy_mode=mode,
                timed_out=True,
                toctou_revalidated=True,
                identity_changed=changed_pre,
                reason="Engine inspection exceeded deadline; applied bounded fallback",
                status_code=StatusCode.TIMEOUT_FALLBACK,
            )
        except Exception as exc:
            with self._lock:
                self._metrics.processed_events += 1
                self._metrics.engine_errors += 1
                self._metrics.record_outcome(FileOutcome.ERROR)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=live_identity.path,
                outcome=FileOutcome.ERROR,
                verdict=Verdict.UNKNOWN,
                policy_action=self.policy_engine.fallback_on_timeout(),
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=True,
                identity_changed=changed_pre,
                reason=f"Engine error: {exc}",
                status_code=StatusCode.ENGINE_UNAVAILABLE,
            )

        # Post-scan TOCTOU check: if the file changed while scanning, re-scan without cache.
        post_identity, post_outcome, changed_post, post_reason = self._revalidate_disk_identity(
            live_identity
        )
        if post_identity is None:
            with self._lock:
                self._metrics.processed_events += 1
                self._metrics.toctou_replacements += 1
                self._metrics.record_outcome(post_outcome)
            return EventProcessingRecord(
                request_id=msg.request_id,
                correlation_id=msg.correlation_id,
                path=live_identity.path,
                outcome=post_outcome,
                verdict=Verdict.UNKNOWN,
                policy_action=self.policy_engine.fallback_on_timeout(),
                policy_mode=mode,
                timed_out=False,
                toctou_revalidated=True,
                identity_changed=True,
                reason=f"File changed during scan: {post_reason}",
                status_code=StatusCode.OK,
            )

        if changed_post:
            with self._lock:
                self._metrics.toctou_replacements += 1
            scan_res = self.engine.scan_file(post_identity.path, use_cache=False)
            live_identity = post_identity

        action, audit_would_block = self.policy_engine.evaluate_verdict(
            live_identity, scan_res.verdict, sha256=scan_res.sha256
        )
<<<<<<< HEAD
        kernel_status = self.bridge.push_kernel_verdict(
            path=live_identity.path,
            action=_KERNEL_ACTION_BY_EVENT[action],
            volume_serial=0,
            file_size_bytes=live_identity.size_bytes,
            mtime_ns=live_identity.mtime_ns,
        )
=======
        self.response_coordinator.handle_file_verdict(
            scan_res,
            event_id=normalized.event_id,
            process_generation=proc_gen,
            process_image=proc_img,
            identity_revalidated=True,
        )
        self._emit_behavior_chains(proc_gen, proc_img)
>>>>>>> a32b8baea47474d91d9a4a947bf06758d5cb1c9c

        with self._lock:
            self._metrics.processed_events += 1
            if audit_would_block:
                self._metrics.audit_would_block += 1
            if action == EventAction.DENY:
                self._metrics.enforced_denies += 1
            self._metrics.record_outcome(scan_res.status)

        return EventProcessingRecord(
            request_id=msg.request_id,
            correlation_id=msg.correlation_id,
            path=live_identity.path,
            outcome=scan_res.status,
            verdict=scan_res.verdict,
            policy_action=action,
            policy_mode=mode,
            timed_out=False,
            toctou_revalidated=True,
            identity_changed=changed_pre or changed_post,
            reason=scan_res.reason,
            status_code=StatusCode.OK,
            scan_result=scan_res,
        )


@dataclass(frozen=True)
class ProcessAccessDecision:
    target_process: str
    caller_process: str
    original_access: int
    granted_access: int
    stripped: bool
    reason: str


class ProcessObProtectionGuard:
    """User-mode mirror of kernel ObRegisterCallbacks & CmRegisterCallbackEx self-defense rules."""

    OB_STRIP_MASK = 0x0001 | 0x0008 | 0x0020 | 0x0800
    PROTECTED_PROCESS_NAMES = frozenset(
        {"sentinelservice.exe", "sentinel.exe", "sentinelcore.exe", "lsass.exe"}
    )
    PROTECTED_REGISTRY_MARKERS = (
        "\\services\\sentinelservice",
        "\\services\\sentinelminifilter",
        "\\software\\sentinelsecurity",
    )

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.handle_strips_total = 0
        self.registry_blocks_total = 0
        self._registry_policy = RegistryPolicyEngine(enforce_mode=True)

    def evaluate_handle_request(
        self,
        *,
        target_process: str,
        caller_process: str,
        desired_access: int,
        caller_is_system: bool = False,
    ) -> ProcessAccessDecision:
        target_norm = Path(target_process.replace("\\", "/")).name.lower()
        caller_norm = Path(caller_process.replace("\\", "/")).name.lower()
        if caller_is_system or target_norm not in self.PROTECTED_PROCESS_NAMES:
            return ProcessAccessDecision(
                target_process=target_process,
                caller_process=caller_process,
                original_access=desired_access,
                granted_access=desired_access,
                stripped=False,
                reason="Allowed without stripping",
            )
        granted = desired_access & ~self.OB_STRIP_MASK
        stripped = granted != desired_access
        if stripped:
            with self._lock:
                self.handle_strips_total += 1
        return ProcessAccessDecision(
            target_process=target_process,
            caller_process=caller_process,
            original_access=desired_access,
            granted_access=granted,
            stripped=stripped,
            reason=(
                f"Stripped dangerous access rights from {caller_norm} targeting protected {target_norm}"
                if stripped
                else "No restricted rights requested"
            ),
        )

    def check_registry_write(self, key_path: str, *, caller_is_trusted: bool = False) -> tuple[bool, str]:
        if caller_is_trusted:
            return True, "Trusted caller permitted"
        decision = self._registry_policy.evaluate(
            key_path=key_path,
            operation="set_value",
            process_name="sentinelservice.exe" if caller_is_trusted else "untrusted.exe",
        )
        if decision.effective_action == RegistryRuleAction.BLOCK:
            with self._lock:
                self.registry_blocks_total += 1
            return False, f"Blocked unauthorized modification of protected key: {key_path}"
        norm = key_path.replace("/", "\\").lower()
        for marker in self.PROTECTED_REGISTRY_MARKERS:
            if marker in norm:
                with self._lock:
                    self.registry_blocks_total += 1
                return False, f"Blocked unauthorized modification of protected key: {key_path}"
        return True, "Non-protected registry key"


class WindowsDefenderParityManager:
    """Unified K1-K5 Defender-parity controller coordinating minifilter IPC, AMSI, WFP, Ob/Cm, and ELAM."""

    def __init__(
        self,
        engine: SentinelEngine,
        *,
        bridge: Optional[WindowsServiceBridge] = None,
        correlator: Optional[WindowsEventCorrelator] = None,
    ) -> None:
        self.engine = engine
        self.bridge = bridge or WindowsServiceBridge()
        self.correlator = correlator or WindowsEventCorrelator(
            self.bridge, self.engine, coalesce_window_seconds=0.0
        )
        self.amsi = AMSIScanBridge(self.engine)
        self.wfp = getattr(self.correlator, "wfp", None) or WFPNetworkMonitorBridge(
            self.engine.definition_store
        )
        self.ob_guard = ProcessObProtectionGuard()

    def inspect_amsi_buffer(
        self,
        content: bytes | str,
        *,
        app_name: str = "PowerShell",
        content_name: str = "script.ps1",
        session_id: int = 1,
    ) -> AMSIScanResult:
        with self.correlator._lock:
            self.correlator._metrics.amsi_buffer_scans += 1
        return self.amsi.inspect_buffer(
            content,
            app_name=app_name,
            content_name=content_name,
            session_id=session_id,
        )

    def invalidate_verdict_cache(self, reason: str = "definition_update") -> int:
        epoch = self.correlator.policy_engine.bump_cache_epoch(reason=reason)
        with self.correlator._lock:
            self.correlator._metrics.cache_epochs_bumped += 1
        return epoch

    def parity_status(self) -> dict[str, object]:
        elam = ELAMBootStatusVerifier.check()
        metrics = self.correlator.get_metrics()
        svc_health = self.bridge.get_health()
        transport_metrics = (
            self.bridge.get_transport_metrics()
            if hasattr(self.bridge, "get_transport_metrics")
            else {}
        )
        return {
            "mode": elam.parity_level,
            "elam": elam.to_dict(),
            "service_running": svc_health.service_running,
            "driver_connected": svc_health.driver_connected,
            "policy_mode": svc_health.policy_mode.value,
            "cache_epoch": self.correlator.policy_engine.cache_epoch,
            "amsi_scans_total": self.amsi.scans_total,
            "amsi_detections_total": self.amsi.detections_total,
            "wfp_events_inspected": self.wfp.events_inspected,
            "wfp_connections_blocked": self.wfp.connections_blocked,
            "ob_handle_strips_total": self.ob_guard.handle_strips_total,
            "cm_registry_blocks_total": self.ob_guard.registry_blocks_total,
            "transport_metrics": transport_metrics,
            "registry_stats": self.correlator.registry_engine.stats(),
            "timeline_summary": self.correlator.timeline.summary(),
            "metrics": {
                "processed_events": metrics.processed_events,
                "image_load_events": metrics.image_load_events,
                "process_protect_events": metrics.process_protect_events,
                "network_connect_events": metrics.network_connect_events,
                "amsi_buffer_scans": metrics.amsi_buffer_scans,
                "process_create_events": metrics.process_create_events,
                "process_exit_events": metrics.process_exit_events,
                "process_image_correlations": metrics.process_image_correlations,
                "process_file_correlations": metrics.process_file_correlations,
                "registry_events": metrics.registry_events,
                "sequence_gaps": metrics.sequence_gaps,
                "replay_rejections": metrics.replay_rejections,
                "reconciliations_triggered": metrics.reconciliations_triggered,
                "tracked_process_instances": len(self.correlator.process_tracker.snapshot()),
                "behavior_chains_detected": metrics.behavior_chains_detected,
                "enforced_denies": metrics.enforced_denies,
            },
        }

