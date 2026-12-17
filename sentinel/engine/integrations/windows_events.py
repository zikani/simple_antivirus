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
from typing import Optional

from sentinel.engine.api import SentinelEngine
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
    cache_epochs_bumped: int = 0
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
    """Bounded process-instance registry resistant to PID reuse and stale exit events."""

    def __init__(
        self, *, max_processes: int = 4096, max_image_loads: int = 64,
        max_file_events: int = 64,
    ) -> None:
        self.max_processes = max(1, int(max_processes))
        self.max_image_loads = max(1, int(max_image_loads))
        self.max_file_events = max(1, int(max_file_events))
        self._lock = threading.RLock()
        self._active: dict[int, ProcessInstance] = {}

    @staticmethod
    def _valid_pid(value: object) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 0xFFFFFFFF

    @staticmethod
    def _valid_create_time(value: object) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0

    def process_create(
        self, *, process_id: int, create_time_100ns: int, image_path: str,
        parent_process_id: int = 0, timestamp_utc_ns: Optional[int] = None,
    ) -> ProcessInstance:
        if not self._valid_pid(process_id) or not self._valid_create_time(create_time_100ns):
            raise ValueError("process_id and create_time_100ns must identify a real process instance")
        if not isinstance(image_path, str) or not image_path or "\x00" in image_path:
            raise ValueError("image_path must be a non-empty path without NUL characters")
        if not isinstance(parent_process_id, int) or isinstance(parent_process_id, bool) or parent_process_id < 0:
            raise ValueError("parent_process_id must be a non-negative integer")
        now = timestamp_utc_ns or time.time_ns()
        if not isinstance(now, int) or isinstance(now, bool) or now <= 0:
            raise ValueError("timestamp_utc_ns must be a positive integer")
        instance = ProcessInstance(
            process_id=process_id,
            create_time_100ns=create_time_100ns,
            image_path=image_path[:1024],
            parent_process_id=parent_process_id,
            first_seen_utc_ns=now,
            last_seen_utc_ns=now,
        )
        with self._lock:
            # A new create event replaces any older instance using the same PID.
            self._active.pop(process_id, None)
            if len(self._active) >= self.max_processes:
                oldest_pid = min(self._active, key=lambda pid: self._active[pid].last_seen_utc_ns)
                self._active.pop(oldest_pid, None)
            self._active[process_id] = instance
        return instance

    def image_load(
        self, *, process_id: int, image_path: str,
        create_time_100ns: Optional[int] = None, timestamp_utc_ns: Optional[int] = None,
    ) -> Optional[ProcessInstance]:
        if not self._valid_pid(process_id) or not isinstance(image_path, str) or not image_path:
            return None
        now = timestamp_utc_ns or time.time_ns()
        with self._lock:
            current = self._active.get(process_id)
            if current is None:
                return None
            if create_time_100ns is not None and create_time_100ns != current.create_time_100ns:
                return None
            loads = (*current.image_loads, image_path[:1024])[-self.max_image_loads:]
            updated = ProcessInstance(
                process_id=current.process_id,
                create_time_100ns=current.create_time_100ns,
                image_path=current.image_path,
                parent_process_id=current.parent_process_id,
                first_seen_utc_ns=current.first_seen_utc_ns,
                last_seen_utc_ns=now,
                image_loads=loads,
                file_events=current.file_events,
            )
            self._active[process_id] = updated
            return updated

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
        now = timestamp_utc_ns or time.time_ns()
        if not isinstance(now, int) or isinstance(now, bool) or now <= 0:
            return None
        with self._lock:
            current = self._active.get(process_id)
            if current is None or current.create_time_100ns != create_time_100ns:
                return None
            events = (*current.file_events, image_path[:1024])[-self.max_file_events:]
            updated = ProcessInstance(
                process_id=current.process_id,
                create_time_100ns=current.create_time_100ns,
                image_path=current.image_path,
                parent_process_id=current.parent_process_id,
                first_seen_utc_ns=current.first_seen_utc_ns,
                last_seen_utc_ns=now,
                image_loads=current.image_loads,
                file_events=events,
            )
            self._active[process_id] = updated
            return updated

    def process_exit(self, *, process_id: int, create_time_100ns: int) -> bool:
        if not self._valid_pid(process_id) or not self._valid_create_time(create_time_100ns):
            return False
        with self._lock:
            current = self._active.get(process_id)
            if current is None or current.create_time_100ns != create_time_100ns:
                return False
            self._active.pop(process_id, None)
            return True

    def get(self, process_id: int) -> Optional[ProcessInstance]:
        with self._lock:
            return self._active.get(process_id)

    def snapshot(self) -> tuple[ProcessInstance, ...]:
        with self._lock:
            return tuple(self._active.values())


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
        queue_maxsize: int = 256,
        coalesce_window_seconds: float = 0.75,
        scan_timeout_seconds: Optional[float] = None,
    ) -> None:
        self.bridge = bridge
        self.engine = engine
        self.policy_engine = policy_engine or WindowsPolicyEngine(bridge.active_policy)
        self.coalesce_window_seconds = max(0.0, float(coalesce_window_seconds))
        self.scan_timeout_seconds = scan_timeout_seconds

        self._lock = threading.Lock()
        self._local_queue: queue.Queue[DriverMessage] = queue.Queue(maxsize=max(1, queue_maxsize))
        self._recent_events: dict[tuple[str, str, int, int], float] = {}
        self._correlation_history: dict[str, list[str]] = {}
        self._metrics = CorrelatorMetrics()
        self.process_tracker = ProcessIdentityTracker()
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sentinel-win-evt")
        self._worker_stop = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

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
                cache_epochs_bumped=self._metrics.cache_epochs_bumped,
                outcomes_by_status=dict(self._metrics.outcomes_by_status),
            )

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
                instance = self.process_tracker.process_create(
                    process_id=process_id,  # type: ignore[arg-type]
                    create_time_100ns=create_time,
                    image_path=event["image_path"],  # type: ignore[arg-type]
                    parent_process_id=event.get("parent_process_id", 0),  # type: ignore[arg-type]
                    timestamp_utc_ns=timestamp if isinstance(timestamp, int) else None,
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

        process_event = msg.payload.get("process_event")
        if isinstance(process_event, dict):
            self.ingest_process_event(process_event)

        process_context = msg.payload.get("process_context")
        if isinstance(process_context, dict) and identity is not None:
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
        norm = key_path.replace("/", "\\").lower()
        if caller_is_trusted:
            return True, "Trusted caller permitted"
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
        self.wfp = WFPNetworkMonitorBridge(self.engine.definition_store)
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
                "tracked_process_instances": len(self.correlator.process_tracker.snapshot()),
                "enforced_denies": metrics.enforced_denies,
            },
        }

