"""Normalized versioned security event schema (v2.0.0) for Sentinel Core.

Provides one canonical envelope unifying kernel minifilter records, native
service IPC messages, user-mode behavioral events, registry events, network
events, AMSI buffers, USB arrivals, and process memory scan telemetry without
collapsing missing/protected identity into synthetic truth.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional

NORMALIZED_EVENT_SCHEMA_VERSION = "2.0.0"


class NormalizedEventType(str, Enum):
    FILE_ACCESS = "file_access"
    FILE_CREATE = "file_create"
    FILE_MODIFIED = "file_modified"
    FILE_RENAME = "file_rename"
    FILE_DELETE = "file_delete"
    FILE_CLEANUP = "file_cleanup"
    PROCESS_CREATE = "process_create"
    PROCESS_EXIT = "process_exit"
    IMAGE_LOAD = "image_load"
    REGISTRY_OP = "registry_op"
    NETWORK_CONNECT = "network_connect"
    MEMORY_SCAN = "memory_scan"
    AMSI_INSPECT = "amsi_inspect"
    OB_HANDLE_STRIP = "ob_handle_strip"
    USB_DEVICE = "usb_device"
    CONTROL_OR_HEALTH = "control_or_health"


class IdentityConfidence(str, Enum):
    KERNEL_VERIFIED = "kernel_verified"
    OS_VERIFIED = "os_verified"
    INFERRED = "inferred"
    PROTECTED_INACCESSIBLE = "protected_inaccessible"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class NormalizedProcessIdentity:
    """Generation-safe process attribution without collecting sensitive CLI secrets."""

    process_id: Optional[int] = None
    create_time_100ns: Optional[int] = None
    parent_process_id: Optional[int] = None
    parent_create_time_100ns: Optional[int] = None
    image_path: str = "unknown"
    signer_status: str = "unknown"
    signer_name: str = ""
    sha256: str = ""
    identity_confidence: IdentityConfidence = IdentityConfidence.UNKNOWN
    metadata_status: str = "unknown"

    def generation_key(self) -> Optional[tuple[int, int]]:
        if (
            isinstance(self.process_id, int)
            and self.process_id > 0
            and isinstance(self.create_time_100ns, int)
            and self.create_time_100ns > 0
        ):
            return (self.process_id, self.create_time_100ns)
        return None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["identity_confidence"] = self.identity_confidence.value
        return d


@dataclass(frozen=True)
class NormalizedObjectIdentity:
    """Target object (file, registry key/value, network endpoint, or memory process)."""

    object_type: str
    path_or_key: str = "unknown"
    volume_serial: Optional[int] = None
    file_id: str = ""
    size_bytes: Optional[int] = None
    mtime_ns: Optional[int] = None
    is_reparse_point: bool = False
    is_ads: bool = False
    registry_hive: str = ""
    registry_operation: str = ""
    value_name: str = ""
    value_data: str = ""
    registry_value_type: str = ""
    registry_security_descriptor: str = ""
    registry_new_key_path: str = ""
    remote_addr: str = ""
    remote_port: Optional[int] = None
    remote_host: str = ""
    outbound: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class NormalizedEvent:
    """Canonical versioned event envelope passed to correlator, rules, and incident timeline."""

    schema_version: str
    event_id: str
    event_type: NormalizedEventType
    source: str
    source_layer: str
    timestamp_utc_ns: int
    correlation_id: str
    request_id: str
    sequence: Optional[int]
    process: NormalizedProcessIdentity
    target: NormalizedObjectIdentity
    provenance: str
    incomplete: bool = False
    incomplete_reasons: tuple[str, ...] = field(default_factory=tuple)
    raw_flags: int = 0
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "source": self.source,
            "source_layer": self.source_layer,
            "timestamp_utc_ns": self.timestamp_utc_ns,
            "correlation_id": self.correlation_id,
            "request_id": self.request_id,
            "sequence": self.sequence,
            "process": self.process.to_dict(),
            "target": self.target.to_dict(),
            "provenance": self.provenance,
            "incomplete": self.incomplete,
            "incomplete_reasons": list(self.incomplete_reasons),
            "raw_flags": self.raw_flags,
            "attributes": dict(self.attributes),
        }


def _looks_like_registry_path(path: str) -> bool:
    low = path.replace("/", "\\").strip().lower()
    return (
        low.startswith("\\registry\\")
        or low.startswith("hklm\\")
        or low.startswith("hkcu\\")
        or low.startswith("hkcr\\")
        or low.startswith("hku\\")
        or low.startswith("hkey_")
        or "\\software\\sentinelsecurity" in low
        or "\\services\\sentinelservice" in low
        or "\\services\\sentinelminifilter" in low
    )


class EventNormalizer:
    """Normalizes IPC, behavioral, registry, network, and memory events into v2 schema."""

    @staticmethod
    def _stable_id(seed: str) -> str:
        return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:24]

    @classmethod
    def from_driver_message(cls, msg: Any) -> NormalizedEvent:
        from sentinel.engine.integrations.windows_service import EventFlag, MessageType

        payload = dict(getattr(msg, "payload", {}) or {})
        flags = int(getattr(msg, "flags", 0) or 0)
        file_identity = getattr(msg, "file_identity", None)
        path_str = str(getattr(file_identity, "path", "") or "")
        msg_type = getattr(msg, "message_type", MessageType.FILE_EVENT)
        ts = int(getattr(msg, "timestamp_utc_ns", 0) or time.time_ns())
        req_id = str(getattr(msg, "request_id", "") or "unknown")
        corr_id = str(getattr(msg, "correlation_id", "") or "unknown")
        seq = payload.get("sequence") if isinstance(payload.get("sequence"), int) and not isinstance(payload.get("sequence"), bool) else None
        event_id = str(payload.get("event_id") or "") or cls._stable_id(
            f"{getattr(msg_type, 'value', msg_type)}|{req_id}|{corr_id}|{ts}|{path_str}|{seq}"
        )

        # Extract process metadata from payload (process_event or process_context)
        proc_ctx = (
            payload.get("process_event")
            if isinstance(payload.get("process_event"), dict)
            else payload.get("process_context")
        )
        incomplete_reasons: list[str] = []
        if isinstance(proc_ctx, dict):
            pid_val = proc_ctx.get("process_id")
            pid = int(pid_val) if isinstance(pid_val, int) and not isinstance(pid_val, bool) and pid_val > 0 else None
            ct_val = proc_ctx.get("create_time_100ns")
            create_time = int(ct_val) if isinstance(ct_val, int) and not isinstance(ct_val, bool) and ct_val > 0 else None
            ppid_val = proc_ctx.get("parent_process_id")
            ppid = int(ppid_val) if isinstance(ppid_val, int) and not isinstance(ppid_val, bool) and ppid_val >= 0 else None
            img = str(proc_ctx.get("image_path") or "").strip() or "unknown"
            conf = (
                IdentityConfidence.KERNEL_VERIFIED
                if (pid and create_time and img != "unknown")
                else (IdentityConfidence.INFERRED if pid else IdentityConfidence.UNKNOWN)
            )
            meta_status = "complete" if (pid and create_time and img != "unknown") else "partial"
            if meta_status != "complete":
                incomplete_reasons.append("partial_process_context")
            proc_id = NormalizedProcessIdentity(
                process_id=pid,
                create_time_100ns=create_time,
                parent_process_id=ppid,
                image_path=img,
                signer_status=str(proc_ctx.get("signer_status") or "unknown"),
                signer_name=str(proc_ctx.get("signer_name") or ""),
                sha256=str(proc_ctx.get("sha256") or ""),
                identity_confidence=conf,
                metadata_status=meta_status,
            )
        else:
            incomplete_reasons.append("missing_process_context")
            proc_id = NormalizedProcessIdentity()

        proc_ev_kind = (
            str(proc_ctx.get("process_event") or "").strip().lower()
            if isinstance(payload.get("process_event"), dict) and isinstance(proc_ctx, dict)
            else ""
        )

        # Classify event type accurately (fixing registry/process/network routing)
        is_reg_payload = isinstance(payload.get("registry_event"), dict)
        is_reg_flag = bool(flags & int(EventFlag.PROCESS_PROTECT)) and (
            is_reg_payload
            or str(payload.get("operation", "")).startswith("registry")
            or _looks_like_registry_path(path_str)
        )

        if msg_type == MessageType.PROCESS_EVENT or proc_ev_kind in ("create", "exit", "image_load"):
            if proc_ev_kind == "exit":
                ev_type = NormalizedEventType.PROCESS_EXIT
            elif proc_ev_kind == "image_load" or (flags & int(EventFlag.IMAGE_LOAD)):
                ev_type = NormalizedEventType.IMAGE_LOAD
            else:
                ev_type = NormalizedEventType.PROCESS_CREATE
            target = NormalizedObjectIdentity(
                object_type="process" if ev_type != NormalizedEventType.IMAGE_LOAD else "image",
                path_or_key=proc_id.image_path if proc_id.image_path != "unknown" else (path_str or "unknown"),
            )
        elif is_reg_payload or is_reg_flag:
            ev_type = NormalizedEventType.REGISTRY_OP
            reg_raw = payload.get("registry_event") if isinstance(payload.get("registry_event"), dict) else {}
            target = NormalizedObjectIdentity(
                object_type="registry",
                path_or_key=str(reg_raw.get("key_path") or path_str or "unknown"),
                registry_hive=str(reg_raw.get("hive") or ""),
                registry_operation=str(reg_raw.get("operation") or payload.get("operation") or "set_value"),
                value_name=str(reg_raw.get("value_name") or ""),
                value_data=str(reg_raw.get("value_data") or ""),
                registry_value_type=str(reg_raw.get("value_type") or ""),
                registry_security_descriptor=str(reg_raw.get("security_descriptor") or ""),
                registry_new_key_path=str(reg_raw.get("new_key_path") or ""),
            )
        elif flags & int(EventFlag.IMAGE_LOAD):
            ev_type = NormalizedEventType.IMAGE_LOAD
            target = NormalizedObjectIdentity(
                object_type="image",
                path_or_key=path_str or "unknown",
                volume_serial=getattr(file_identity, "volume_serial", None),
                file_id=str(getattr(file_identity, "file_id", "") or ""),
                size_bytes=getattr(file_identity, "size_bytes", None),
                mtime_ns=getattr(file_identity, "mtime_ns", None),
            )
        elif flags & int(EventFlag.NETWORK_CONNECT):
            ev_type = NormalizedEventType.NETWORK_CONNECT
            net = payload.get("network_event") if isinstance(payload.get("network_event"), dict) else payload
            target = NormalizedObjectIdentity(
                object_type="network",
                path_or_key=str(net.get("remote_host") or net.get("remote_addr") or path_str or "unknown"),
                remote_addr=str(net.get("remote_addr") or ""),
                remote_port=int(net["remote_port"]) if isinstance(net.get("remote_port"), int) else None,
                remote_host=str(net.get("remote_host") or ""),
                outbound=bool(net.get("outbound", True)),
            )
        elif flags & int(EventFlag.AMSI_BUFFER):
            ev_type = NormalizedEventType.AMSI_INSPECT
            target = NormalizedObjectIdentity(
                object_type="amsi_buffer",
                path_or_key=str(payload.get("content_name") or path_str or "inline_buffer"),
                size_bytes=int(payload["content_size"]) if isinstance(payload.get("content_size"), int) else None,
            )
        elif flags & int(EventFlag.PROCESS_PROTECT):
            ev_type = NormalizedEventType.OB_HANDLE_STRIP
            target = NormalizedObjectIdentity(
                object_type="process_handle",
                path_or_key=path_str or str(payload.get("target_process") or "unknown"),
            )
        elif file_identity is not None:
            op_low = str(payload.get("operation", "")).strip().lower()
            if flags & int(EventFlag.RENAME):
                ev_type = NormalizedEventType.FILE_RENAME
            elif op_low == "delete":
                ev_type = NormalizedEventType.FILE_DELETE
            elif op_low == "cleanup":
                ev_type = NormalizedEventType.FILE_CLEANUP
            elif op_low == "create":
                ev_type = NormalizedEventType.FILE_CREATE
            elif op_low == "write":
                ev_type = NormalizedEventType.FILE_MODIFIED
            elif flags & int(EventFlag.MODIFIED):
                ev_type = NormalizedEventType.FILE_MODIFIED
            else:
                ev_type = NormalizedEventType.FILE_ACCESS
            target = NormalizedObjectIdentity(
                object_type="file",
                path_or_key=path_str,
                volume_serial=int(file_identity.volume_serial),
                file_id=str(file_identity.file_id),
                size_bytes=int(file_identity.size_bytes),
                mtime_ns=int(file_identity.mtime_ns),
                is_reparse_point=bool(file_identity.is_reparse_point),
                is_ads=bool(file_identity.is_ads),
            )
        else:
            ev_type = NormalizedEventType.CONTROL_OR_HEALTH
            target = NormalizedObjectIdentity(object_type="control", path_or_key="control")

        if ev_type != NormalizedEventType.CONTROL_OR_HEALTH and target.path_or_key == "unknown":
            incomplete_reasons.append("unknown_target")

        source_layer = "mock_driver" if msg_type == MessageType.MOCK_EVENT else "native_ipc"
        return NormalizedEvent(
            schema_version=NORMALIZED_EVENT_SCHEMA_VERSION,
            event_id=event_id,
            event_type=ev_type,
            source=str(getattr(msg_type, "value", msg_type)),
            source_layer=source_layer,
            timestamp_utc_ns=ts,
            correlation_id=corr_id,
            request_id=req_id,
            sequence=seq,
            process=proc_id,
            target=target,
            provenance=f"ipc:{getattr(msg_type, 'value', msg_type)}",
            incomplete=bool(incomplete_reasons),
            incomplete_reasons=tuple(dict.fromkeys(incomplete_reasons)),
            raw_flags=flags,
            attributes={k: v for k, v in payload.items() if k not in ("process_event", "process_context")},
        )

    @classmethod
    def from_registry_event(
        cls,
        event: Any,
        *,
        create_time_100ns: Optional[int] = None,
        source: str = "registry_monitor",
        sequence: Optional[int] = None,
    ) -> NormalizedEvent:
        ts = time.time_ns()
        key_path = str(getattr(event, "key_path", "unknown") or "unknown")
        val_name = str(getattr(event, "value_name", "") or "")
        val_data = str(getattr(event, "value_data", "") or "")
        val_type = str(getattr(event, "value_type", "") or "")
        sec_desc = str(getattr(event, "security_descriptor", "") or "")
        new_key_path = str(getattr(event, "new_key_path", "") or "")
        op = str(getattr(event, "operation", "set_value") or "set_value")
        pid = getattr(event, "pid", None)
        pname = str(getattr(event, "process_name", "") or "").strip() or "unknown"
        hive = str(getattr(event, "hive", "") or "")
        reasons: list[str] = []
        if not pid or not create_time_100ns:
            reasons.append("missing_process_generation")
        if pname == "unknown":
            reasons.append("unknown_process_image")
        conf = (
            IdentityConfidence.KERNEL_VERIFIED
            if (pid and create_time_100ns and pname != "unknown")
            else (IdentityConfidence.INFERRED if pid else IdentityConfidence.UNKNOWN)
        )
        return NormalizedEvent(
            schema_version=NORMALIZED_EVENT_SCHEMA_VERSION,
            event_id=cls._stable_id(f"reg|{key_path}|{val_name}|{op}|{pid}|{ts}|{sequence}"),
            event_type=NormalizedEventType.REGISTRY_OP,
            source=source,
            source_layer="user_mode_bridge",
            timestamp_utc_ns=ts,
            correlation_id=f"reg-{pid or 0}",
            request_id=f"reg-{ts}",
            sequence=sequence,
            process=NormalizedProcessIdentity(
                process_id=int(pid) if isinstance(pid, int) and pid > 0 else None,
                create_time_100ns=create_time_100ns,
                image_path=pname,
                identity_confidence=conf,
                metadata_status="complete" if not reasons else "partial",
            ),
            target=NormalizedObjectIdentity(
                object_type="registry",
                path_or_key=key_path,
                registry_hive=hive,
                registry_operation=op,
                value_name=val_name,
                value_data=val_data,
                registry_value_type=val_type,
                registry_security_descriptor=sec_desc,
                registry_new_key_path=new_key_path,
            ),
            provenance=source,
            incomplete=bool(reasons),
            incomplete_reasons=tuple(reasons),
        )

    @classmethod
    def from_memory_scan(
        cls,
        result: Any,
        *,
        sequence: Optional[int] = None,
    ) -> NormalizedEvent:
        ts = time.time_ns()
        pid = int(getattr(result, "pid", 0) or 0)
        ct = getattr(result, "create_time_100ns", None)
        img = str(getattr(result, "process_image", "") or "unknown")
        reasons = list(getattr(result, "incomplete_reasons", []) or [])
        return NormalizedEvent(
            schema_version=NORMALIZED_EVENT_SCHEMA_VERSION,
            event_id=cls._stable_id(f"mem|{pid}|{ct}|{ts}|{sequence}"),
            event_type=NormalizedEventType.MEMORY_SCAN,
            source="memory_scanner",
            source_layer="engine",
            timestamp_utc_ns=ts,
            correlation_id=f"mem-{pid}",
            request_id=f"mem-{ts}",
            sequence=sequence,
            process=NormalizedProcessIdentity(
                process_id=pid if pid > 0 else None,
                create_time_100ns=ct if isinstance(ct, int) and ct > 0 else None,
                image_path=img,
                identity_confidence=(
                    IdentityConfidence.OS_VERIFIED
                    if (pid > 0 and ct)
                    else (IdentityConfidence.INFERRED if pid > 0 else IdentityConfidence.UNKNOWN)
                ),
                metadata_status="complete" if not getattr(result, "process_error", None) else "partial",
            ),
            target=NormalizedObjectIdentity(
                object_type="process_memory",
                path_or_key=f"pid:{pid}" if pid > 0 else "unknown",
                size_bytes=int(getattr(result, "bytes_scanned", 0) or 0),
            ),
            provenance="engine:memory_scanner",
            incomplete=not bool(getattr(result, "inspection_complete", False)),
            incomplete_reasons=tuple(reasons),
            attributes={
                "verdict": getattr(getattr(result, "verdict", None), "value", "unknown"),
                "status": getattr(getattr(result, "status", None), "value", "unknown"),
                "coverage_ratio": getattr(result, "coverage_ratio", None),
            },
        )


class SequenceTracker:
    """Thread-safe monotonic sequence tracker for gap, replay, and reconnect loss accounting."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_sequence: Optional[int] = None
        self._accepted = 0
        self._gaps = 0
        self._missing_events_estimated = 0
        self._replays = 0
        self._dropped = 0
        self._reconciliations = 0

    def record(self, sequence: Optional[int]) -> str:
        """Record an event sequence ID. Returns ``'ok'``, ``'gap'``, ``'replay'``, or ``'unsequenced'``."""
        if sequence is None or isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            return "unsequenced"
        with self._lock:
            if self._last_sequence is None:
                self._last_sequence = sequence
                self._accepted += 1
                return "ok"
            if sequence <= self._last_sequence:
                self._replays += 1
                return "replay"
            delta = sequence - self._last_sequence
            if delta > 1:
                self._gaps += 1
                self._missing_events_estimated += delta - 1
                self._last_sequence = sequence
                self._accepted += 1
                return "gap"
            self._last_sequence = sequence
            self._accepted += 1
            return "ok"

    def record_drop(self, count: int = 1) -> None:
        if count <= 0:
            return
        with self._lock:
            self._dropped += int(count)

    def reconcile(self, expected_next_sequence: Optional[int] = None) -> dict[str, Any]:
        """Mark a stream reconciliation point (e.g., after service reconnect or drop burst)."""
        with self._lock:
            self._reconciliations += 1
            if (
                expected_next_sequence is not None
                and not isinstance(expected_next_sequence, bool)
                and isinstance(expected_next_sequence, int)
                and expected_next_sequence >= 0
            ):
                if self._last_sequence is not None and expected_next_sequence > self._last_sequence + 1:
                    missing = expected_next_sequence - (self._last_sequence + 1)
                    self._gaps += 1
                    self._missing_events_estimated += missing
                self._last_sequence = max(self._last_sequence or 0, expected_next_sequence - 1) if expected_next_sequence > 0 else None
            return self._stats_unlocked()

    def _stats_unlocked(self) -> dict[str, Any]:
        return {
            "last_sequence": self._last_sequence,
            "accepted": self._accepted,
            "gaps": self._gaps,
            "missing_events_estimated": self._missing_events_estimated,
            "replays": self._replays,
            "dropped": self._dropped,
            "reconciliations": self._reconciliations,
        }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return self._stats_unlocked()


__all__ = [
    "EventNormalizer",
    "IdentityConfidence",
    "NORMALIZED_EVENT_SCHEMA_VERSION",
    "NormalizedEvent",
    "NormalizedEventType",
    "NormalizedObjectIdentity",
    "NormalizedProcessIdentity",
    "SequenceTracker",
]
