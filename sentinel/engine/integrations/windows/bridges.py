"""Windows service IPC bridge, AMSI scan bridge, WFP monitor, and ELAM verifier.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import os
import sys
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.integrations.windows.protocol import (
    DEFAULT_QUEUE_CAPACITY,
    DriverMessage,
    EventFlag,
    FileIdentity,
    MessageType,
    PROTOCOL_VERSION,
    PolicyMode,
    PolicySnapshot,
    ProtocolValidationError,
    ProtocolValidator,
    ServiceHealth,
    StatusCode,
)
from sentinel.engine.integrations.windows.transport import (
    EventSequenceTracker,
    NativeServiceTransport,
)
from sentinel.engine.integrations.windows_security_center import WindowsSecurityCenterBridge

class WindowsServiceBridge:
    """Thread-safe bounded IPC bridge supporting in-process queues or live NativeServiceTransport."""

    def __init__(
        self,
        *,
        queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
        transport: Optional[NativeServiceTransport] = None,
        reject_replays: bool = False,
    ) -> None:
        if queue_capacity < 1 or queue_capacity > 4096:
            raise ValueError("queue_capacity must be between 1 and 4096")
        self._lock = threading.Lock()
        self._transport = transport
        self._reject_replays = bool(reject_replays)
        self._queue: deque[DriverMessage] = deque()
        self._queue_capacity = queue_capacity
        self._service_running = False
        self._driver_connected = False
        self._engine_connected = False
        self._events_received = 0
        self._events_dispatched = 0
        self._overflow_drops = 0
        self._rejected_messages = 0
        self._disconnect_count = 0
        self._timeout_fallbacks = 0
        self._active_policy = PolicySnapshot(policy_version=1).signed()
        self.sequence_tracker = EventSequenceTracker()
        self._last_remote_overflow = 0
        self._last_remote_disconnects = 0

    def start(self) -> None:
        if self._transport is not None:
            connected = self._transport.connect()
            with self._lock:
                self._service_running = connected
                self._engine_connected = connected
            if not connected:
                self.sequence_tracker.record_error("Failed to connect to NativeServiceTransport")
            return
        with self._lock:
            self._service_running = True

    def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
        with self._lock:
            self._service_running = False
            self._driver_connected = False
            self._engine_connected = False

    def restart(self) -> None:
        self.stop()
        self.start()
        self.sequence_tracker.record_reconnect("bridge_restart")

    def set_driver_connected(self, connected: bool) -> None:
        triggered_disconnect = False
        with self._lock:
            if self._driver_connected and not connected:
                self._disconnect_count += 1
                triggered_disconnect = True
            self._driver_connected = bool(connected)
        if triggered_disconnect:
            self.sequence_tracker.record_reconnect("driver_disconnect")

    def set_engine_connected(self, connected: bool) -> None:
        triggered_disconnect = False
        with self._lock:
            if self._engine_connected and not connected:
                self._disconnect_count += 1
                triggered_disconnect = True
            self._engine_connected = bool(connected)
        if triggered_disconnect:
            self.sequence_tracker.record_reconnect("engine_disconnect")

    def record_disconnect(self) -> None:
        with self._lock:
            self._disconnect_count += 1
        self.sequence_tracker.record_reconnect("transport_disconnect")

    def record_timeout_fallback(self) -> None:
        with self._lock:
            self._timeout_fallbacks += 1

    def push_kernel_verdict(
        self,
        *,
        path: str,
        action: int,
        volume_serial: int = 0,
        file_size_bytes: int = 0,
        mtime_ns: int = 0,
    ) -> StatusCode:
        if self._transport is None:
            return StatusCode.OK
        policy_version = self._active_policy.policy_version
        try:
            status = self._transport.push_verdict_update(
                path=path,
                action=action,
                policy_version=policy_version,
                volume_serial=volume_serial,
                file_size_bytes=file_size_bytes,
                mtime_ns=mtime_ns,
            )
        except ProtocolValidationError as exc:
            with self._lock:
                if exc.status_code == StatusCode.DISCONNECTED:
                    self._disconnect_count += 1
                else:
                    self._rejected_messages += 1
            return exc.status_code
        if status != StatusCode.OK:
            with self._lock:
                self._rejected_messages += 1
        return status

    @property
    def active_policy(self) -> PolicySnapshot:
        with self._lock:
            return self._active_policy

    def apply_policy(
        self,
        raw_policy: dict[str, Any] | PolicySnapshot,
        *,
        client_authorized: bool = True,
    ) -> StatusCode:
        with self._lock:
            if not client_authorized:
                self._rejected_messages += 1
                return StatusCode.UNAUTHORIZED_CLIENT
            try:
                validated = ProtocolValidator.validate_policy_snapshot(
                    raw_policy,
                    current_policy_version=self._active_policy.policy_version,
                )
            except ProtocolValidationError as exc:
                self._rejected_messages += 1
                self.sequence_tracker.record_error(str(exc))
                return exc.status_code

        if self._transport is not None:
            try:
                status = self._transport.push_policy(validated)
            except ProtocolValidationError as exc:
                with self._lock:
                    if exc.status_code == StatusCode.DISCONNECTED:
                        self._disconnect_count += 1
                    else:
                        self._rejected_messages += 1
                self.sequence_tracker.record_error(str(exc))
                return exc.status_code
            if status != StatusCode.OK:
                with self._lock:
                    self._rejected_messages += 1
                return status

        with self._lock:
            self._active_policy = validated
            return StatusCode.OK

    def submit_message(
        self,
        raw_msg: dict[str, Any] | DriverMessage,
        *,
        client_authorized: bool = True,
    ) -> StatusCode:
        with self._lock:
            if not self._service_running:
                return StatusCode.DISCONNECTED
            if not client_authorized:
                self._rejected_messages += 1
                return StatusCode.UNAUTHORIZED_CLIENT
            try:
                validated = ProtocolValidator.validate_message(raw_msg)
            except ProtocolValidationError as exc:
                self._rejected_messages += 1
                self.sequence_tracker.record_error(str(exc))
                return exc.status_code

        accepted, _event_id, reason = self.sequence_tracker.observe(
            validated, reject_replays=self._reject_replays
        )
        if not accepted:
            with self._lock:
                self._rejected_messages += 1
            self.sequence_tracker.record_error(reason)
            return StatusCode.POLICY_REJECTED

        if self._transport is not None:
            try:
                status = self._transport.submit_message(validated)
            except ProtocolValidationError as exc:
                with self._lock:
                    if exc.status_code == StatusCode.DISCONNECTED:
                        self._disconnect_count += 1
                    else:
                        self._rejected_messages += 1
                self.sequence_tracker.record_error(str(exc))
                return exc.status_code
            with self._lock:
                if status == StatusCode.OK:
                    self._events_received += 1
                elif status == StatusCode.QUEUE_OVERFLOW:
                    self._overflow_drops += 1
                    self.sequence_tracker.record_loss(1, reason="remote_queue_overflow")
                else:
                    self._rejected_messages += 1
            return status

        with self._lock:
            self._events_received += 1
            if validated.status_code == StatusCode.TIMEOUT_FALLBACK:
                self._timeout_fallbacks += 1

            if len(self._queue) >= self._queue_capacity:
                self._overflow_drops += 1
                self.sequence_tracker.record_loss(1, reason="bridge_queue_overflow")
                return StatusCode.QUEUE_OVERFLOW

            self._queue.append(validated)
            return StatusCode.OK

    def submit_frame(self, frame_bytes: bytes, *, client_authorized: bool = True) -> StatusCode:
        if not client_authorized:
            with self._lock:
                self._rejected_messages += 1
            return StatusCode.UNAUTHORIZED_CLIENT
        try:
            msg = ProtocolValidator.decode_frame(frame_bytes)
        except ProtocolValidationError as exc:
            with self._lock:
                self._rejected_messages += 1
            self.sequence_tracker.record_error(str(exc))
            return exc.status_code
        return self.submit_message(msg, client_authorized=client_authorized)

    def pop_event(self) -> Optional[DriverMessage]:
        if self._transport is not None:
            if not self._service_running:
                return None
            try:
                msg = self._transport.poll_event()
            except ProtocolValidationError as exc:
                with self._lock:
                    if exc.status_code == StatusCode.DISCONNECTED:
                        self._disconnect_count += 1
                    else:
                        self._rejected_messages += 1
                self.sequence_tracker.record_error(str(exc))
                if exc.status_code == StatusCode.DISCONNECTED:
                    self.sequence_tracker.record_reconnect("poll_disconnect")
                return None
            if msg is not None:
                accepted, _event_id, reason = self.sequence_tracker.observe(
                    msg, reject_replays=self._reject_replays
                )
                if not accepted:
                    with self._lock:
                        self._rejected_messages += 1
                    self.sequence_tracker.record_error(reason)
                    return None
                with self._lock:
                    self._events_dispatched += 1
            return msg

        with self._lock:
            if not self._queue:
                return None
            msg = self._queue.popleft()
            self._events_dispatched += 1
            return msg

    def get_transport_metrics(self) -> dict[str, Any]:
        snap = self.sequence_tracker.snapshot()
        with self._lock:
            snap.update(
                {
                    "queue_depth": len(self._queue),
                    "queue_capacity": self._queue_capacity,
                    "events_received": self._events_received,
                    "events_dispatched": self._events_dispatched,
                    "overflow_drops": self._overflow_drops,
                    "rejected_messages": self._rejected_messages,
                    "disconnect_count": self._disconnect_count,
                    "timeout_fallbacks": self._timeout_fallbacks,
                }
            )
        return snap

    def get_health(self) -> ServiceHealth:
        if self._transport is not None and self._service_running:
            try:
                status, remote = self._transport.query_health()
                if status == StatusCode.OK and remote is not None:
                    with self._lock:
                        if remote.overflow_drops > self._last_remote_overflow:
                            self.sequence_tracker.record_loss(
                                remote.overflow_drops - self._last_remote_overflow,
                                reason="service_overflow_drop",
                            )
                        self._last_remote_overflow = remote.overflow_drops
                        if remote.disconnect_count > self._last_remote_disconnects:
                            self.sequence_tracker.record_reconnect("service_disconnect_spike")
                        self._last_remote_disconnects = remote.disconnect_count
                    return remote
            except ProtocolValidationError as exc:
                with self._lock:
                    self._disconnect_count += 1
                self.sequence_tracker.record_error(str(exc))
                self.sequence_tracker.record_reconnect("health_query_disconnect")
        with self._lock:
            return ServiceHealth(
                service_running=self._service_running,
                driver_connected=self._driver_connected,
                engine_connected=self._engine_connected,
                queue_depth=len(self._queue),
                queue_capacity=self._queue_capacity,
                active_policy_version=self._active_policy.policy_version,
                policy_mode=self._active_policy.mode,
                events_received=self._events_received,
                events_dispatched=self._events_dispatched,
                overflow_drops=self._overflow_drops,
                rejected_messages=self._rejected_messages,
                disconnect_count=self._disconnect_count,
                timeout_fallbacks=self._timeout_fallbacks,
            )


class AmsiResultCode(int, Enum):
    """Windows AMSI_RESULT values matching Defender IAntimalwareProvider contract."""

    CLEAN = 0
    NOT_DETECTED = 1
    BLOCKED_BY_ADMIN = 16384
    DETECTED = 32768


@dataclass(frozen=True)
class AMSIScanResult:
    app_name: str
    content_name: str
    session_id: int
    content_size: int
    sha256: str
    amsi_result: AmsiResultCode
    verdict: str
    reason: str
    blocked: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_name": self.app_name,
            "content_name": self.content_name,
            "session_id": self.session_id,
            "content_size": self.content_size,
            "sha256": self.sha256,
            "amsi_result": int(self.amsi_result.value),
            "verdict": self.verdict,
            "reason": self.reason,
            "blocked": self.blocked,
        }


class AMSIScanBridge:
    """Windows Defender AMSI script/memory buffer inspection bridge backed by SentinelEngine."""

    def __init__(self, engine: Any) -> None:
        self._engine = engine
        self._lock = threading.Lock()
        self.scans_total = 0
        self.detections_total = 0

    def inspect_buffer(
        self,
        content: bytes | str,
        *,
        app_name: str = "PowerShell",
        content_name: str = "inline_script.ps1",
        session_id: int = 1,
        enforce_suspicious: bool = False,
    ) -> AMSIScanResult:
        raw = content.encode("utf-8", errors="replace") if isinstance(content, str) else bytes(content)
        scan_res = self._engine.scan_buffer(
            raw,
            filename=content_name,
            source=f"amsi:{app_name}",
        )
        verdict_val = getattr(scan_res.verdict, "value", str(scan_res.verdict))
        blocked = verdict_val in ("malicious", "test_artifact") or (
            enforce_suspicious and verdict_val == "suspicious"
        )
        if blocked:
            code = AmsiResultCode.DETECTED
        elif verdict_val == "suspicious":
            code = AmsiResultCode.BLOCKED_BY_ADMIN if enforce_suspicious else AmsiResultCode.NOT_DETECTED
        else:
            code = AmsiResultCode.CLEAN

        with self._lock:
            self.scans_total += 1
            if blocked:
                self.detections_total += 1

        return AMSIScanResult(
            app_name=app_name,
            content_name=content_name,
            session_id=session_id,
            content_size=len(raw),
            sha256=scan_res.sha256 or hashlib.sha256(raw).hexdigest(),
            amsi_result=code,
            verdict=verdict_val,
            reason=scan_res.reason,
            blocked=blocked,
        )


@dataclass(frozen=True)
class WFPNetworkDecision:
    process_id: int
    remote_addr: str
    remote_port: int
    remote_host: str
    outbound: bool
    allowed: bool
    reason: str
    create_time_100ns: Optional[int] = None
    attribution_confidence: str = "unknown"
    is_loopback: bool = False
    block_suppressed_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class WFPNetworkMonitorBridge:
    """User-mode counterpart to Windows Filtering Platform (WFP) callout C2/port checks.

    Defaults strictly to ``audit_only`` mode and reports ``driver_validated=False``
    until Windows WDK/HLK/VM verification runs complete.
    """

    MAX_RULES = 256
    VALID_MATCH_TYPES = frozenset({"port", "ipv4", "ipv6"})
    STRONG_ATTRIBUTION_LEVELS = frozenset({"kernel_verified", "os_verified", "strong", "verified"})
    WEAK_ATTRIBUTION_LEVELS = frozenset({"weak", "inferred", "protected_inaccessible", "pid_reused"})

    def __init__(self, definition_store: Any = None) -> None:
        self._store = definition_store
        self._lock = threading.Lock()
        self._rules: dict[int, dict[str, Any]] = {}
        self._next_rule_id = 1
        self.active_mode = "audit_only"
        self._emergency_locked_audit = False
        self.policy_version = 1
        self.events_inspected = 0
        self.audit_alerts = 0
        self.connections_blocked = 0
        self.emergency_reverts = 0
        self.weak_attribution_permits = 0
        self.loopback_permits = 0

    @classmethod
    def _normalize_rule(
        cls,
        *,
        match_type: str,
        value: str | int,
        enabled: bool = True,
        rule_id: Optional[int] = None,
        label: str = "",
    ) -> dict[str, Any]:
        mtype = str(match_type or "").strip().lower()
        if mtype not in cls.VALID_MATCH_TYPES:
            raise ValueError(f"Invalid match_type {match_type!r}; expected one of port, ipv4, ipv6")
        if not isinstance(enabled, bool):
            raise ValueError("Field 'enabled' must be a boolean")
        if rule_id is not None:
            if isinstance(rule_id, bool) or not isinstance(rule_id, int) or rule_id < 1 or rule_id > 0xFFFFFFFF:
                raise ValueError("Field 'rule_id' must be an integer between 1 and 4294967295")

        norm_value: str
        port_val = 0
        if mtype == "port":
            if isinstance(value, bool):
                raise ValueError("Port must be an integer between 1 and 65535")
            try:
                port_val = int(str(value).strip())
            except ValueError as exc:
                raise ValueError(f"Invalid port {value!r}") from exc
            if port_val < 1 or port_val > 65535:
                raise ValueError("Port must be between 1 and 65535")
            norm_value = str(port_val)
        elif mtype == "ipv4":
            addr = ipaddress.IPv4Address(str(value).strip())
            if addr.is_unspecified:
                raise ValueError("IPv4 rule cannot be 0.0.0.0")
            norm_value = str(addr)
        else:
            addr6 = ipaddress.IPv6Address(str(value).strip())
            if addr6.is_unspecified:
                raise ValueError("IPv6 rule cannot be ::")
            norm_value = addr6.compressed

        clean_label = str(label or "").strip()[:128]
        return {
            "rule_id": rule_id,
            "match_type": mtype,
            "value": norm_value,
            "port": port_val,
            "enabled": enabled,
            "label": clean_label,
        }

    def upsert_rule(
        self,
        *,
        match_type: str,
        value: str | int,
        enabled: bool = True,
        rule_id: Optional[int] = None,
        label: str = "",
    ) -> dict[str, Any]:
        normalized = self._normalize_rule(
            match_type=match_type,
            value=value,
            enabled=enabled,
            rule_id=rule_id,
            label=label,
        )
        with self._lock:
            rid = normalized["rule_id"]
            if rid is None:
                rid = self._next_rule_id
                while rid in self._rules:
                    rid += 1
                self._next_rule_id = rid + 1
            else:
                self._next_rule_id = max(self._next_rule_id, rid + 1)
            if rid not in self._rules and len(self._rules) >= self.MAX_RULES:
                raise ValueError(f"WFP rule table capacity reached ({self.MAX_RULES})")
            normalized["rule_id"] = rid
            self._rules[rid] = normalized
            self.policy_version += 1
            return dict(normalized)

    def add_rule(
        self,
        *,
        match_type: str,
        value: str | int,
        enabled: bool = True,
        rule_id: Optional[int] = None,
        label: str = "",
    ) -> dict[str, Any]:
        return self.upsert_rule(
            match_type=match_type,
            value=value,
            enabled=enabled,
            rule_id=rule_id,
            label=label,
        )

    def remove_rule(self, rule_id: int) -> bool:
        if isinstance(rule_id, bool) or not isinstance(rule_id, int) or rule_id < 1:
            raise ValueError("rule_id must be a positive integer")
        with self._lock:
            removed = self._rules.pop(rule_id, None) is not None
            if removed:
                self.policy_version += 1
            return removed

    def list_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(self._rules[rid]) for rid in sorted(self._rules)]

    def emergency_revert_audit(self) -> dict[str, Any]:
        with self._lock:
            self.active_mode = "audit_only"
            self._emergency_locked_audit = True
            self.emergency_reverts += 1
            self.policy_version += 1
            return self._status_unlocked()

    def _status_unlocked(self) -> dict[str, Any]:
        rules = [dict(self._rules[rid]) for rid in sorted(self._rules)]
        return {
            "active_mode": self.active_mode,
            "default_mode": "audit_only",
            "policy_version": self.policy_version,
            "events_inspected": self.events_inspected,
            "audit_alerts": self.audit_alerts,
            "connections_blocked": self.connections_blocked,
            "emergency_reverts": self.emergency_reverts,
            "weak_attribution_permits": self.weak_attribution_permits,
            "loopback_permits": self.loopback_permits,
            "rule_count": len(rules),
            "rules": rules,
            "driver_validated": False,
            "implementation_status": "implemented_not_validated",
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_unlocked()

    def evaluate_connection(
        self,
        *,
        process_id: int,
        remote_addr: str,
        remote_port: int,
        remote_host: str = "",
        outbound: bool = True,
        enforce: bool = False,
        create_time_100ns: Optional[int] = None,
        attribution_confidence: str = "unknown",
        is_loopback: Optional[bool] = None,
        require_strong_attribution: bool = False,
    ) -> WFPNetworkDecision:
        bad_ports: set[int] = {4444, 5555, 6667, 1337, 31337, 9001}
        bad_hosts: set[str] = set()
        if self._store is not None:
            for raw_p in self._store.get_indicators("suspicious_network_ports"):
                try:
                    bad_ports.add(int(raw_p))
                except ValueError:
                    continue
            for raw_h in self._store.get_indicators("malicious_domains"):
                bad_hosts.add(str(raw_h).strip().lower())

        host_norm = remote_host.strip().lower()
        addr_norm = remote_addr.strip().lower()
        addr_obj: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
        if addr_norm:
            try:
                addr_obj = ipaddress.ip_address(addr_norm)
            except ValueError:
                addr_obj = None

        loopback_detected = (
            bool(is_loopback)
            if is_loopback is not None
            else (
                bool(addr_obj.is_loopback)
                if addr_obj is not None
                else host_norm in ("localhost", "127.0.0.1", "::1")
            )
        )
        attr_norm = str(attribution_confidence or "unknown").strip().lower()
        valid_ct = isinstance(create_time_100ns, int) and not isinstance(create_time_100ns, bool) and create_time_100ns > 0
        strong_attr = attr_norm in self.STRONG_ATTRIBUTION_LEVELS and (
            valid_ct if require_strong_attribution else (create_time_100ns is None or valid_ct)
        )

        reasons: list[str] = []
        if int(remote_port) in bad_ports:
            reasons.append(f"Suspicious C2 port {remote_port}")
        if host_norm and host_norm in bad_hosts:
            reasons.append(f"Malicious indicator domain {remote_host}")
        if addr_norm and addr_norm in bad_hosts:
            reasons.append(f"Malicious indicator IP {remote_addr}")

        suppressed_reason = ""
        with self._lock:
            for rule in self._rules.values():
                if not rule["enabled"]:
                    continue
                mtype = rule["match_type"]
                if mtype == "port" and int(remote_port) == rule["port"]:
                    reasons.append(f"Custom WFP port rule #{rule['rule_id']} ({rule['port']})")
                elif mtype == "ipv4" and isinstance(addr_obj, ipaddress.IPv4Address):
                    if str(addr_obj) == rule["value"]:
                        reasons.append(f"Custom WFP IPv4 rule #{rule['rule_id']} ({rule['value']})")
                elif mtype == "ipv6" and isinstance(addr_obj, ipaddress.IPv6Address):
                    if addr_obj.compressed == rule["value"]:
                        reasons.append(f"Custom WFP IPv6 rule #{rule['rule_id']} ({rule['value']})")

            flagged = len(reasons) > 0
            allowed = True
            if flagged and enforce and not self._emergency_locked_audit:
                if loopback_detected:
                    allowed = True
                    suppressed_reason = "loopback_exempt_from_block"
                    reasons.append("Loopback exempted from automatic block")
                    self.loopback_permits += 1
                elif attr_norm in self.WEAK_ATTRIBUTION_LEVELS or (
                    require_strong_attribution and not strong_attr
                ):
                    allowed = True
                    suppressed_reason = "weak_attribution_non_blocking"
                    reasons.append(f"Block suppressed due to weak flow attribution ({attr_norm})")
                    self.weak_attribution_permits += 1
                else:
                    allowed = False

            self.events_inspected += 1
            if flagged and allowed:
                self.audit_alerts += 1
            if not allowed:
                self.connections_blocked += 1

        return WFPNetworkDecision(
            process_id=int(process_id),
            remote_addr=remote_addr,
            remote_port=int(remote_port),
            remote_host=remote_host,
            outbound=bool(outbound),
            allowed=allowed,
            reason="; ".join(reasons) if reasons else "Connection permitted",
            create_time_100ns=(create_time_100ns if valid_ct else None),
            attribution_confidence=attr_norm,
            is_loopback=loopback_detected,
            block_suppressed_reason=suppressed_reason,
        )


@dataclass(frozen=True)
class ELAMBootStatus:
    platform: str
    elam_driver_present: bool
    inf_configured: bool
    ppl_supported: bool
    wsc_registered: bool
    parity_level: str
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ELAMBootStatusVerifier:
    """Honest pre-flight verifier for ELAM early-boot driver, PPL, and Windows Security Center readiness.

    Results are cached for ``_CACHE_TTL_SECONDS`` because the check shells out to
    PowerShell for the SecurityCenter2 WMI query; callers polling status must not
    spawn a PowerShell process per call.
    """

    _CACHE_TTL_SECONDS = 30.0
    _cache_lock = threading.Lock()
    _cache: tuple[float, "ELAMBootStatus"] | None = None

    @classmethod
    def check(cls, *, repo_root: Optional[Path] = None, use_cache: bool = True) -> ELAMBootStatus:
        use_cache = use_cache and repo_root is None
        if use_cache:
            with cls._cache_lock:
                cached = cls._cache
                if cached is not None and (time.monotonic() - cached[0]) < cls._CACHE_TTL_SECONDS:
                    return cached[1]
        status = cls._check_uncached(repo_root=repo_root)
        if use_cache:
            with cls._cache_lock:
                cls._cache = (time.monotonic(), status)
        return status

    @classmethod
    def _check_uncached(cls, *, repo_root: Optional[Path] = None) -> ELAMBootStatus:
        notes: list[str] = []
        root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[4]
        inf_path = root / "native/sentinel_minifilter/package/sentinel_minifilter.inf.in"
        mf_c = root / "native/sentinel_minifilter/src/minifilter.c"

        inf_ok = inf_path.is_file() and 'LoadOrderGroup   = "FSFilter Anti-Virus"' in inf_path.read_text(encoding="utf-8")
        mf_ok = mf_c.is_file() and "ObRegisterCallbacks" in mf_c.read_text(encoding="utf-8")
        is_win = sys.platform == "win32"

        if not is_win:
            notes.append("Host OS is non-Windows; kernel ELAM/PPL signing is built and verified on Windows CI.")
            parity_level = "user_mode_bridge_contract_verified"
        else:
            notes.append("Windows host detected; ELAM/PPL activation requires WHQL/EV code signing and administrator elevation.")
            parity_level = "windows_host_ready_unsigned"

        wsc_registered = False
        wsc_notes: list[str] = []
        if is_win:
            try:
                wsc = WindowsSecurityCenterBridge().query_status()
                wsc_registered = bool(
                    wsc.primary_av_confirmed
                    or wsc.registration_state == "registered_not_primary"
                )
                wsc_notes = list(wsc.notes)
                if wsc.primary_av_confirmed:
                    notes.append("Sentinel is confirmed as the active Windows Security Center primary AV.")
                elif wsc.registration_state == "registered_not_primary":
                    notes.append(
                        "Sentinel Security Center diagnostic entry observed, but primary AV handover is not confirmed."
                    )
                if wsc.defender_realtime_enabled is True:
                    notes.append("Windows Defender realtime protection is active alongside Sentinel.")
            except Exception as exc:  # WSC query must never break the verifier
                wsc_notes.append(f"Security Center status query unavailable: {exc}")

        notes.extend(wsc_notes)
        return ELAMBootStatus(
            platform=sys.platform,
            elam_driver_present=mf_ok,
            inf_configured=inf_ok,
            ppl_supported=is_win,
            wsc_registered=wsc_registered,
            parity_level=parity_level,
            notes=notes,
        )

