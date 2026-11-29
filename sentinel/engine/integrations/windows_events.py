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
    DriverMessage,
    FileIdentity,
    PolicyMode,
    PolicySnapshot,
    StatusCode,
    TimeoutFallback,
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
    outcomes_by_status: dict[str, int] = field(default_factory=dict)

    def record_outcome(self, outcome: FileOutcome) -> None:
        key = outcome.value
        self.outcomes_by_status[key] = self.outcomes_by_status.get(key, 0) + 1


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

    @property
    def snapshot(self) -> PolicySnapshot:
        with self._lock:
            return self._snapshot

    def update_snapshot(self, snapshot: PolicySnapshot) -> None:
        with self._lock:
            if snapshot.policy_version < self._snapshot.policy_version:
                raise ValueError("Policy rollback rejected")
            self._snapshot = snapshot
            self._cache.clear()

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

    def process_message(self, msg: DriverMessage) -> EventProcessingRecord:
        self.policy_engine.update_snapshot(self.bridge.active_policy)
        identity = msg.file_identity
        mode = self.policy_engine.snapshot.mode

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
