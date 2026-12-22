"""Windows service IPC bridge, protocol validation, health reporting, and mock event source.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from enum import Enum, IntFlag
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.errors import SentinelEngineError
from sentinel.engine.integrations.windows_security_center import WindowsSecurityCenterBridge

PROTOCOL_MAGIC = 0x4C544E53
PROTOCOL_VERSION = 2
MAX_PAYLOAD_BYTES = 4096
MAX_FRAME_BYTES = 8192
MAX_PATH_CHARS = 1024
MAX_ID_CHARS = 64
MIN_DEADLINE_MS = 10
MAX_DEADLINE_MS = 250
DEFAULT_DEADLINE_MS = 75
DEFAULT_QUEUE_CAPACITY = 256

_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_FILE_ID_RE = re.compile(r"^[A-Fa-f0-9:-]{1,64}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")

_ALLOWED_MESSAGE_KEYS = frozenset(
    {
        "protocol_version",
        "message_type",
        "payload_length",
        "request_id",
        "correlation_id",
        "timestamp_utc_ns",
        "flags",
        "status_code",
        "file_identity",
        "payload",
    }
)
_ALLOWED_IDENTITY_KEYS = frozenset(
    {
        "path",
        "volume_serial",
        "file_id",
        "size_bytes",
        "mtime_ns",
        "is_reparse_point",
        "is_ads",
    }
)
_ALLOWED_POLICY_KEYS = frozenset(
    {
        "protocol_version",
        "policy_version",
        "mode",
        "decision_deadline_ms",
        "timeout_fallback",
        "cache_ttl_seconds",
        "enforce_known_malicious_only",
        "excluded_prefixes",
        "blocked_sha256",
        "allowed_sha256",
        "signature_sha256",
    }
)


class MessageType(str, Enum):
    FILE_EVENT = "file_event"
    MOCK_EVENT = "mock_event"
    POLICY_QUERY = "policy_query"
    POLICY_DECISION = "policy_decision"
    POLICY_SNAPSHOT_PUSH = "policy_snapshot_push"
    HEALTH_QUERY = "health_query"
    HEALTH_REPORT = "health_report"
    ACK = "ack"
    ERROR = "error"
    EVENT_POLL = "event_poll"
    EVENT_EMPTY = "event_empty"
    PROCESS_EVENT = "process_event"
    VERDICT_UPDATE = "verdict_update"
    SURFACE_POLICY_UPDATE = "surface_policy_update"
    SURFACE_STATUS_QUERY = "surface_status_query"
    SURFACE_STATUS_REPORT = "surface_status_report"


class StatusCode(str, Enum):
    OK = "ok"
    TIMEOUT_FALLBACK = "timeout_fallback"
    QUEUE_OVERFLOW = "queue_overflow"
    INVALID_VERSION = "invalid_version"
    INVALID_LENGTH = "invalid_length"
    INVALID_TYPE = "invalid_type"
    MALFORMED_PAYLOAD = "malformed_payload"
    UNAUTHORIZED_CLIENT = "unauthorized_client"
    POLICY_REJECTED = "policy_rejected"
    ENGINE_UNAVAILABLE = "engine_unavailable"
    DISCONNECTED = "disconnected"


class PolicyMode(str, Enum):
    TELEMETRY_ONLY = "telemetry_only"
    AUDIT_ONLY = "audit_only"
    CONTROLLED_ENFORCE = "controlled_enforce"


SURFACE_CFG_MAGIC = 0x5346434E


class SurfaceFlag(IntFlag):
    NONE = 0x00
    REGISTRY = 0x01
    FILEOPEN = 0x02
    TAMPER_WRITE = 0x04
    ALL = 0x07


class SurfaceAction(int, Enum):
    DISABLE = 0
    ENABLE = 1
    ROLLBACK = 2
    KILL_SWITCH = 3


@dataclass(frozen=True)
class SurfaceStatus:
    """Read-only snapshot of independent kernel enforcement surfaces & kill-switch."""

    protocol_version: int = PROTOCOL_VERSION
    enabled_surfaces: int = 0
    kill_switch_active: bool = False
    policy_version: int = 1
    active_mode: PolicyMode = PolicyMode.TELEMETRY_ONLY
    decision_deadline_ms: int = DEFAULT_DEADLINE_MS
    kill_switch_activations: int = 0
    hard_allowlist_bypasses: int = 0
    fail_open_fallbacks: int = 0
    driver_connected: bool = False
    implementation_status: str = "implemented_not_validated"

    def active_surface_names(self) -> list[str]:
        names: list[str] = []
        if self.enabled_surfaces & int(SurfaceFlag.REGISTRY):
            names.append("registry")
        if self.enabled_surfaces & int(SurfaceFlag.FILEOPEN):
            names.append("fileopen")
        if self.enabled_surfaces & int(SurfaceFlag.TAMPER_WRITE):
            names.append("tamper_write")
        return names

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": int(self.protocol_version),
            "enabled_surfaces": int(self.enabled_surfaces),
            "active_surfaces": self.active_surface_names(),
            "kill_switch_active": bool(self.kill_switch_active),
            "policy_version": int(self.policy_version),
            "active_mode": self.active_mode.value,
            "decision_deadline_ms": int(self.decision_deadline_ms),
            "kill_switch_activations": int(self.kill_switch_activations),
            "hard_allowlist_bypasses": int(self.hard_allowlist_bypasses),
            "fail_open_fallbacks": int(self.fail_open_fallbacks),
            "driver_connected": bool(self.driver_connected),
            "implementation_status": self.implementation_status,
        }


def parse_surface_flag(name: str) -> SurfaceFlag:
    normalized = name.strip().lower().replace("-", "_")
    mapping = {
        "registry": SurfaceFlag.REGISTRY,
        "fileopen": SurfaceFlag.FILEOPEN,
        "file_open": SurfaceFlag.FILEOPEN,
        "tamper_write": SurfaceFlag.TAMPER_WRITE,
        "tamper": SurfaceFlag.TAMPER_WRITE,
        "all": SurfaceFlag.ALL,
    }
    if normalized not in mapping:
        raise ValueError(
            f"Unknown kernel surface {name!r}; expected one of: registry, fileopen, tamper_write"
        )
    return mapping[normalized]


class TimeoutFallback(str, Enum):
    ALLOW_AND_LOG = "allow_and_log"
    AUDIT_AND_QUEUE = "audit_and_queue"


class EventFlag(IntFlag):
    NONE = 0x00
    EXECUTE_INTENT = 0x01
    MODIFIED = 0x02
    RENAME = 0x04
    REPARSE_POINT = 0x08
    ADS = 0x10
    IMAGE_LOAD = 0x20
    PROCESS_PROTECT = 0x40
    NETWORK_CONNECT = 0x80
    AMSI_BUFFER = 0x100


class ProtocolValidationError(SentinelEngineError):
    """Raised when an IPC frame, message envelope, or policy snapshot fails validation."""

    def __init__(self, status_code: StatusCode, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class FileIdentity:
    path: str
    volume_serial: int
    file_id: str
    size_bytes: int
    mtime_ns: int
    is_reparse_point: bool = False
    is_ads: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "volume_serial": self.volume_serial,
            "file_id": self.file_id,
            "size_bytes": self.size_bytes,
            "mtime_ns": self.mtime_ns,
            "is_reparse_point": self.is_reparse_point,
            "is_ads": self.is_ads,
        }


@dataclass(frozen=True)
class DriverMessage:
    protocol_version: int
    message_type: MessageType
    payload_length: int
    request_id: str
    correlation_id: str
    timestamp_utc_ns: int
    flags: int = 0
    status_code: StatusCode = StatusCode.OK
    file_identity: Optional[FileIdentity] = None
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "protocol_version": self.protocol_version,
            "message_type": self.message_type.value,
            "payload_length": self.payload_length,
            "request_id": self.request_id,
            "correlation_id": self.correlation_id,
            "timestamp_utc_ns": self.timestamp_utc_ns,
            "flags": self.flags,
            "status_code": self.status_code.value,
            "payload": dict(self.payload),
        }
        if self.file_identity is not None:
            data["file_identity"] = self.file_identity.to_dict()
        return data


@dataclass(frozen=True)
class PolicySnapshot:
    policy_version: int
    mode: PolicyMode = PolicyMode.TELEMETRY_ONLY
    decision_deadline_ms: int = DEFAULT_DEADLINE_MS
    timeout_fallback: TimeoutFallback = TimeoutFallback.ALLOW_AND_LOG
    cache_ttl_seconds: int = 60
    enforce_known_malicious_only: bool = True
    excluded_prefixes: tuple[str, ...] = ()
    blocked_sha256: tuple[str, ...] = ()
    allowed_sha256: tuple[str, ...] = ()
    protocol_version: int = PROTOCOL_VERSION
    signature_sha256: str = ""

    def canonical_digest(self) -> str:
        canonical = {
            "protocol_version": self.protocol_version,
            "policy_version": self.policy_version,
            "mode": self.mode.value,
            "decision_deadline_ms": self.decision_deadline_ms,
            "timeout_fallback": self.timeout_fallback.value,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "enforce_known_malicious_only": self.enforce_known_malicious_only,
            "excluded_prefixes": list(self.excluded_prefixes),
            "blocked_sha256": list(self.blocked_sha256),
            "allowed_sha256": list(self.allowed_sha256),
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def signed(self) -> "PolicySnapshot":
        digest = self.canonical_digest()
        return PolicySnapshot(
            protocol_version=self.protocol_version,
            policy_version=self.policy_version,
            mode=self.mode,
            decision_deadline_ms=self.decision_deadline_ms,
            timeout_fallback=self.timeout_fallback,
            cache_ttl_seconds=self.cache_ttl_seconds,
            enforce_known_malicious_only=self.enforce_known_malicious_only,
            excluded_prefixes=self.excluded_prefixes,
            blocked_sha256=self.blocked_sha256,
            allowed_sha256=self.allowed_sha256,
            signature_sha256=digest,
        )

    def to_dict(self) -> dict[str, Any]:
        digest = self.signature_sha256 or self.canonical_digest()
        return {
            "protocol_version": self.protocol_version,
            "policy_version": self.policy_version,
            "mode": self.mode.value,
            "decision_deadline_ms": self.decision_deadline_ms,
            "timeout_fallback": self.timeout_fallback.value,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "enforce_known_malicious_only": self.enforce_known_malicious_only,
            "excluded_prefixes": list(self.excluded_prefixes),
            "blocked_sha256": list(self.blocked_sha256),
            "allowed_sha256": list(self.allowed_sha256),
            "signature_sha256": digest,
        }


@dataclass(frozen=True)
class ServiceHealth:
    service_running: bool
    driver_connected: bool
    engine_connected: bool
    queue_depth: int
    queue_capacity: int
    active_policy_version: int
    policy_mode: PolicyMode
    events_received: int
    events_dispatched: int
    overflow_drops: int
    rejected_messages: int
    disconnect_count: int
    timeout_fallbacks: int

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["policy_mode"] = self.policy_mode.value
        return data


class ProtocolValidator:
    """Fail-closed validator for versioned IPC messages, frames, and policy snapshots."""

    @classmethod
    def validate_file_identity(cls, raw: dict[str, Any] | FileIdentity) -> FileIdentity:
        data = raw.to_dict() if isinstance(raw, FileIdentity) else raw
        if not isinstance(data, dict):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "file_identity must be a mapping"
            )
        extra = set(data.keys()) - _ALLOWED_IDENTITY_KEYS
        if extra:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"Unexpected file_identity fields: {sorted(extra)}",
            )
        missing = _ALLOWED_IDENTITY_KEYS - set(data.keys())
        if missing:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"Missing file_identity fields: {sorted(missing)}",
            )

        path = data["path"]
        if not isinstance(path, str) or not (1 <= len(path) <= MAX_PATH_CHARS) or "\x00" in path:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Invalid file_identity.path"
            )

        vol = data["volume_serial"]
        size_bytes = data["size_bytes"]
        mtime_ns = data["mtime_ns"]
        if (
            isinstance(vol, bool)
            or not isinstance(vol, int)
            or vol < 0
            or isinstance(size_bytes, bool)
            or not isinstance(size_bytes, int)
            or size_bytes < 0
            or isinstance(mtime_ns, bool)
            or not isinstance(mtime_ns, int)
            or mtime_ns < 0
        ):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Negative or non-integer file_identity metadata"
            )

        file_id = data["file_id"]
        if not isinstance(file_id, str) or not _FILE_ID_RE.match(file_id):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Invalid file_identity.file_id"
            )

        is_reparse = data["is_reparse_point"]
        is_ads = data["is_ads"]
        if not isinstance(is_reparse, bool) or not isinstance(is_ads, bool):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Invalid boolean flags in file_identity"
            )

        return FileIdentity(
            path=path,
            volume_serial=vol,
            file_id=file_id,
            size_bytes=size_bytes,
            mtime_ns=mtime_ns,
            is_reparse_point=is_reparse,
            is_ads=is_ads,
        )

    @classmethod
    def validate_message(cls, raw: dict[str, Any] | DriverMessage) -> DriverMessage:
        data = raw.to_dict() if isinstance(raw, DriverMessage) else raw
        if not isinstance(data, dict):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "IPC message must be a JSON object"
            )

        extra = set(data.keys()) - _ALLOWED_MESSAGE_KEYS
        if extra:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, f"Unexpected message fields: {sorted(extra)}"
            )

        required = _ALLOWED_MESSAGE_KEYS - {"file_identity"}
        missing = required - set(data.keys())
        if missing:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, f"Missing required message fields: {sorted(missing)}"
            )

        version = data["protocol_version"]
        if isinstance(version, bool) or not isinstance(version, int) or version != PROTOCOL_VERSION:
            raise ProtocolValidationError(
                StatusCode.INVALID_VERSION, f"Unsupported protocol_version: {version!r}"
            )

        try:
            msg_type = MessageType(data["message_type"])
        except ValueError as exc:
            raise ProtocolValidationError(
                StatusCode.INVALID_TYPE, f"Unknown message_type: {data['message_type']!r}"
            ) from exc

        payload_length = data["payload_length"]
        if (
            isinstance(payload_length, bool)
            or not isinstance(payload_length, int)
            or payload_length < 0
            or payload_length > MAX_PAYLOAD_BYTES
        ):
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, f"Invalid payload_length: {payload_length!r}"
            )

        request_id = data["request_id"]
        correlation_id = data["correlation_id"]
        if (
            not isinstance(request_id, str)
            or not _ID_RE.match(request_id)
            or not isinstance(correlation_id, str)
            or not _ID_RE.match(correlation_id)
        ):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Invalid request_id or correlation_id"
            )

        timestamp_utc_ns = data["timestamp_utc_ns"]
        if (
            isinstance(timestamp_utc_ns, bool)
            or not isinstance(timestamp_utc_ns, int)
            or timestamp_utc_ns < 1
        ):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "timestamp_utc_ns must be >= 1"
            )

        flags = data["flags"]
        if (
            isinstance(flags, bool)
            or not isinstance(flags, int)
            or flags < 0
            or flags > 0xFFFFFFFF
        ):
            raise ProtocolValidationError(StatusCode.MALFORMED_PAYLOAD, "Invalid flags value")

        try:
            status_code = StatusCode(data["status_code"])
        except ValueError as exc:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, f"Unknown status_code: {data['status_code']!r}"
            ) from exc

        payload = data["payload"]
        if not isinstance(payload, dict):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "payload must be an object"
            )
        encoded_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        if len(encoded_payload) > MAX_PAYLOAD_BYTES:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH,
                f"Serialized payload exceeds {MAX_PAYLOAD_BYTES} bytes",
            )

        identity_raw = data.get("file_identity")
        file_identity: Optional[FileIdentity] = None
        if identity_raw is not None:
            file_identity = cls.validate_file_identity(identity_raw)
        elif msg_type in (MessageType.FILE_EVENT, MessageType.MOCK_EVENT, MessageType.POLICY_QUERY):
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"{msg_type.value} requires file_identity metadata",
            )

        return DriverMessage(
            protocol_version=version,
            message_type=msg_type,
            payload_length=payload_length,
            request_id=request_id,
            correlation_id=correlation_id,
            timestamp_utc_ns=timestamp_utc_ns,
            flags=flags,
            status_code=status_code,
            file_identity=file_identity,
            payload=dict(payload),
        )

    @classmethod
    def validate_policy_snapshot(
        cls,
        raw: dict[str, Any] | PolicySnapshot,
        *,
        current_policy_version: int = 0,
        require_valid_digest: bool = True,
    ) -> PolicySnapshot:
        data = raw.to_dict() if isinstance(raw, PolicySnapshot) else raw
        if not isinstance(data, dict):
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, "Policy snapshot must be a mapping"
            )
        extra = set(data.keys()) - _ALLOWED_POLICY_KEYS
        if extra:
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, f"Unexpected policy fields: {sorted(extra)}"
            )
        missing = _ALLOWED_POLICY_KEYS - set(data.keys())
        if missing:
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, f"Missing policy fields: {sorted(missing)}"
            )

        version = data["protocol_version"]
        if isinstance(version, bool) or not isinstance(version, int) or version != PROTOCOL_VERSION:
            raise ProtocolValidationError(
                StatusCode.INVALID_VERSION, f"Invalid policy protocol_version: {version!r}"
            )

        pol_ver = data["policy_version"]
        if (
            isinstance(pol_ver, bool)
            or not isinstance(pol_ver, int)
            or pol_ver < 1
            or pol_ver < current_policy_version
        ):
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED,
                f"Policy version {pol_ver!r} rejected (current={current_policy_version})",
            )

        try:
            mode = PolicyMode(data["mode"])
            fallback = TimeoutFallback(data["timeout_fallback"])
        except ValueError as exc:
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, "Invalid policy mode or timeout_fallback"
            ) from exc

        deadline = data["decision_deadline_ms"]
        ttl = data["cache_ttl_seconds"]
        if (
            isinstance(deadline, bool)
            or not isinstance(deadline, int)
            or not (MIN_DEADLINE_MS <= deadline <= MAX_DEADLINE_MS)
        ):
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED,
                f"decision_deadline_ms must be between {MIN_DEADLINE_MS} and {MAX_DEADLINE_MS}",
            )
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not (5 <= ttl <= 3600):
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, "cache_ttl_seconds must be within [5, 3600]"
            )

        if data["enforce_known_malicious_only"] is not True:
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED,
                "enforce_known_malicious_only must remain True",
            )

        excluded = data["excluded_prefixes"]
        blocked = data["blocked_sha256"]
        allowed = data["allowed_sha256"]
        if (
            not isinstance(excluded, list)
            or len(excluded) > 64
            or any(not isinstance(p, str) or not (1 <= len(p) <= 260) for p in excluded)
        ):
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, "Invalid excluded_prefixes"
            )
        for name, hashes in (("blocked_sha256", blocked), ("allowed_sha256", allowed)):
            if (
                not isinstance(hashes, list)
                or len(hashes) > 1024
                or any(not isinstance(h, str) or not _SHA256_RE.match(h) for h in hashes)
            ):
                raise ProtocolValidationError(
                    StatusCode.POLICY_REJECTED, f"Invalid SHA-256 entry in {name}"
                )

        sig = data["signature_sha256"]
        if not isinstance(sig, str) or not _SHA256_RE.match(sig):
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, "Invalid policy signature_sha256 format"
            )

        snap = PolicySnapshot(
            protocol_version=version,
            policy_version=pol_ver,
            mode=mode,
            decision_deadline_ms=deadline,
            timeout_fallback=fallback,
            cache_ttl_seconds=ttl,
            enforce_known_malicious_only=True,
            excluded_prefixes=tuple(excluded),
            blocked_sha256=tuple(blocked),
            allowed_sha256=tuple(allowed),
            signature_sha256=sig,
        )
        if require_valid_digest and snap.canonical_digest() != sig:
            raise ProtocolValidationError(
                StatusCode.POLICY_REJECTED, "Policy signature_sha256 mismatch"
            )
        return snap

    @classmethod
    def encode_frame(cls, msg: DriverMessage) -> bytes:
        validated = cls.validate_message(msg)
        body = json.dumps(validated.to_dict(), separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        if len(body) > MAX_FRAME_BYTES:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, f"Encoded frame exceeds {MAX_FRAME_BYTES} bytes"
            )
        return struct.pack("<I", len(body)) + body

    @classmethod
    def decode_frame(cls, frame: bytes) -> DriverMessage:
        if not isinstance(frame, (bytes, bytearray)) or len(frame) < 4:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, "Frame missing 4-byte length prefix"
            )
        declared_len = struct.unpack("<I", frame[:4])[0]
        if declared_len == 0 or declared_len > MAX_FRAME_BYTES:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, f"Declared frame length invalid: {declared_len}"
            )
        body = bytes(frame[4:])
        if len(body) != declared_len:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, "Frame body length mismatch"
            )
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, f"Malformed UTF-8/JSON frame: {exc}"
            ) from exc
        return cls.validate_message(parsed)


class MockDriverEventSource:
    """Deterministic local generator of valid DriverMessage events for K0-K3 headless pipelines."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0

    def build_file_event(
        self,
        path: Path | str,
        *,
        operation: str = "modified",
        flags: int = int(EventFlag.MODIFIED),
        correlation_id: Optional[str] = None,
        status_code: StatusCode = StatusCode.OK,
        is_ads: bool = False,
        is_reparse_point: Optional[bool] = None,
    ) -> DriverMessage:
        with self._lock:
            self._seq += 1
            seq = self._seq

        target = Path(path)
        size_bytes = 0
        mtime_ns = time.time_ns()
        reparse = bool(is_reparse_point) if is_reparse_point is not None else target.is_symlink()
        file_id = f"{seq:016x}"
        volume_serial = 0x534E544C

        try:
            st = os.lstat(target)
            size_bytes = int(st.st_size)
            mtime_ns = int(st.st_mtime_ns)
            if st.st_ino:
                file_id = f"{st.st_ino:016x}"
            if st.st_dev:
                volume_serial = int(st.st_dev)
            if is_reparse_point is None:
                reparse = os.path.islink(target)
        except OSError:
            pass

        if reparse:
            flags |= int(EventFlag.REPARSE_POINT)
        if is_ads:
            flags |= int(EventFlag.ADS)

        payload_obj = {"operation": operation}
        payload_bytes = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
        corr = correlation_id or f"mock-corr-{seq}"

        return DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.MOCK_EVENT,
            payload_length=len(payload_bytes),
            request_id=f"mock-req-{seq}",
            correlation_id=corr,
            timestamp_utc_ns=time.time_ns(),
            flags=flags,
            status_code=status_code,
            file_identity=FileIdentity(
                path=str(target),
                volume_serial=volume_serial,
                file_id=file_id,
                size_bytes=size_bytes,
                mtime_ns=mtime_ns,
                is_reparse_point=reparse,
                is_ads=is_ads,
            ),
            payload=payload_obj,
        )


_MESSAGE_TYPE_TO_INT = {
    MessageType.FILE_EVENT: 1,
    MessageType.MOCK_EVENT: 2,
    MessageType.POLICY_QUERY: 3,
    MessageType.POLICY_DECISION: 4,
    MessageType.POLICY_SNAPSHOT_PUSH: 5,
    MessageType.HEALTH_QUERY: 6,
    MessageType.HEALTH_REPORT: 7,
    MessageType.ACK: 8,
    MessageType.ERROR: 9,
    MessageType.EVENT_POLL: 10,
    MessageType.EVENT_EMPTY: 11,
    MessageType.PROCESS_EVENT: 12,
    MessageType.VERDICT_UPDATE: 13,
    MessageType.SURFACE_POLICY_UPDATE: 14,
    MessageType.SURFACE_STATUS_QUERY: 15,
    MessageType.SURFACE_STATUS_REPORT: 16,
}
_INT_TO_MESSAGE_TYPE = {v: k for k, v in _MESSAGE_TYPE_TO_INT.items()}

_STATUS_CODE_TO_INT = {
    StatusCode.OK: 0,
    StatusCode.TIMEOUT_FALLBACK: 1,
    StatusCode.QUEUE_OVERFLOW: 2,
    StatusCode.INVALID_VERSION: 3,
    StatusCode.INVALID_LENGTH: 4,
    StatusCode.INVALID_TYPE: 5,
    StatusCode.MALFORMED_PAYLOAD: 6,
    StatusCode.UNAUTHORIZED_CLIENT: 7,
    StatusCode.POLICY_REJECTED: 8,
    StatusCode.ENGINE_UNAVAILABLE: 9,
    StatusCode.DISCONNECTED: 10,
}
_INT_TO_STATUS_CODE = {v: k for k, v in _STATUS_CODE_TO_INT.items()}

_POLICY_MODE_TO_INT = {
    PolicyMode.TELEMETRY_ONLY: 1,
    PolicyMode.AUDIT_ONLY: 2,
    PolicyMode.CONTROLLED_ENFORCE: 3,
}
_INT_TO_POLICY_MODE = {v: k for k, v in _POLICY_MODE_TO_INT.items()}

_FALLBACK_TO_INT = {
    TimeoutFallback.ALLOW_AND_LOG: 1,
    TimeoutFallback.AUDIT_AND_QUEUE: 2,
}


class CBinaryFileIdentity(ctypes.LittleEndianStructure):
    _fields_ = [
        ("volume_serial", ctypes.c_uint64),
        ("size_bytes", ctypes.c_uint64),
        ("mtime_ns", ctypes.c_uint64),
        ("is_reparse_point", ctypes.c_uint32),
        ("is_ads", ctypes.c_uint32),
        ("file_id", ctypes.c_char * MAX_ID_CHARS),
        ("path", ctypes.c_char * MAX_PATH_CHARS),
    ]


class CBinaryMessageHeader(ctypes.LittleEndianStructure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("protocol_version", ctypes.c_uint32),
        ("message_type", ctypes.c_uint32),
        ("payload_length", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("status_code", ctypes.c_uint32),
        ("timestamp_utc_ns", ctypes.c_uint64),
        ("request_id", ctypes.c_char * MAX_ID_CHARS),
        ("correlation_id", ctypes.c_char * MAX_ID_CHARS),
    ]


class CBinaryIpcMessage(ctypes.LittleEndianStructure):
    _fields_ = [
        ("header", CBinaryMessageHeader),
        ("has_file_identity", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("file_identity", CBinaryFileIdentity),
        ("payload", ctypes.c_uint8 * MAX_PAYLOAD_BYTES),
    ]


class CBinaryPolicySnapshot(ctypes.LittleEndianStructure):
    _fields_ = [
        ("protocol_version", ctypes.c_uint32),
        ("policy_version", ctypes.c_uint32),
        ("mode", ctypes.c_uint32),
        ("decision_deadline_ms", ctypes.c_uint32),
        ("timeout_fallback", ctypes.c_uint32),
        ("cache_ttl_seconds", ctypes.c_uint32),
        ("enforce_known_malicious_only", ctypes.c_uint32),
    ]


class CBinaryServiceHealth(ctypes.LittleEndianStructure):
    _fields_ = [
        ("service_running", ctypes.c_uint32),
        ("driver_connected", ctypes.c_uint32),
        ("engine_connected", ctypes.c_uint32),
        ("queue_depth", ctypes.c_uint32),
        ("queue_capacity", ctypes.c_uint32),
        ("active_policy_version", ctypes.c_uint32),
        ("policy_mode", ctypes.c_uint32),
        ("events_received", ctypes.c_uint64),
        ("events_dispatched", ctypes.c_uint64),
        ("overflow_drops", ctypes.c_uint64),
        ("rejected_messages", ctypes.c_uint64),
        ("disconnect_count", ctypes.c_uint64),
        ("timeout_fallbacks", ctypes.c_uint64),
    ]


class CBinaryDriverRecordWire(ctypes.LittleEndianStructure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("protocol_version", ctypes.c_uint32),
        ("operation", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("timestamp_utc_ns", ctypes.c_uint64),
        ("volume_serial", ctypes.c_uint64),
        ("file_size_bytes", ctypes.c_uint64),
        ("mtime_ns", ctypes.c_uint64),
        ("create_time_100ns", ctypes.c_uint64),
        ("process_id", ctypes.c_uint32),
        ("parent_process_id", ctypes.c_uint32),
        ("is_reparse_point", ctypes.c_uint32),
        ("is_ads", ctypes.c_uint32),
        ("path_chars", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
        ("path_utf16", ctypes.c_uint16 * 512),
    ]


class CBinaryKernelVerdictUpdate(ctypes.LittleEndianStructure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("path_hash", ctypes.c_uint64),
        ("protocol_version", ctypes.c_uint32),
        ("policy_version", ctypes.c_uint32),
        ("volume_serial", ctypes.c_uint64),
        ("file_size_bytes", ctypes.c_uint64),
        ("mtime_ns", ctypes.c_uint64),
        ("action", ctypes.c_uint32),
        ("expires_at_tick_ms", ctypes.c_uint32),
    ]


class CBinarySurfacePolicyCommand(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("protocol_version", ctypes.c_uint32),
        ("policy_version", ctypes.c_uint32),
        ("surface_mask", ctypes.c_uint32),
        ("action", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


class CBinarySurfaceStatus(ctypes.Structure):
    _fields_ = [
        ("protocol_version", ctypes.c_uint32),
        ("enabled_surfaces", ctypes.c_uint32),
        ("kill_switch_active", ctypes.c_uint32),
        ("policy_version", ctypes.c_uint32),
        ("active_mode", ctypes.c_uint32),
        ("decision_deadline_ms", ctypes.c_uint32),
        ("kill_switch_activations", ctypes.c_uint64),
        ("hard_allowlist_bypasses", ctypes.c_uint64),
        ("fail_open_fallbacks", ctypes.c_uint64),
    ]


class BinaryProtocolCodec:
    """Packs/unpacks exact C ABI SentinelIpcMessage, SentinelPolicySnapshot, and Health structs."""

    IPC_MESSAGE_SIZE = ctypes.sizeof(CBinaryIpcMessage)
    DRIVER_RECORD_SIZE = ctypes.sizeof(CBinaryDriverRecordWire)
    VERDICT_UPDATE_SIZE = ctypes.sizeof(CBinaryKernelVerdictUpdate)
    SURFACE_CMD_SIZE = ctypes.sizeof(CBinarySurfacePolicyCommand)
    SURFACE_STATUS_SIZE = ctypes.sizeof(CBinarySurfaceStatus)
    HEALTH_SIZE = ctypes.sizeof(CBinaryServiceHealth)
    POLICY_SIZE = ctypes.sizeof(CBinaryPolicySnapshot)

    @classmethod
    def abi_layout(cls) -> dict[str, Any]:
        """Return exact ctypes struct sizes and field offsets for C ABI verification."""
        structs: dict[str, type[ctypes.Structure]] = {
            "SentinelMessageHeader": CBinaryMessageHeader,
            "SentinelFileIdentity": CBinaryFileIdentity,
            "SentinelIpcMessage": CBinaryIpcMessage,
            "SentinelPolicySnapshot": CBinaryPolicySnapshot,
            "SentinelServiceHealth": CBinaryServiceHealth,
            "SentinelDriverRecordWire": CBinaryDriverRecordWire,
        }
        layout: dict[str, Any] = {}
        for name, st_cls in structs.items():
            offsets = {
                field_name: int(getattr(st_cls, field_name).offset)
                for field_name, _field_type in st_cls._fields_
            }
            layout[name] = {
                "size": int(ctypes.sizeof(st_cls)),
                "offsets": offsets,
            }
        return layout

    @classmethod
    def _decode_cstr(cls, raw: bytes) -> str:
        nul = raw.find(b"\x00")
        sliced = raw if nul == -1 else raw[:nul]
        return sliced.decode("utf-8", errors="strict")

    @classmethod
    def pack_driver_record(
        cls,
        path: str,
        *,
        operation: int = 2,
        flags: int = int(EventFlag.MODIFIED),
        volume_serial: int = 0x534E544C,
        file_size_bytes: int = 0,
        mtime_ns: int = 1,
        process_id: int = 1000,
        create_time_100ns: int = 0,
        parent_process_id: int = 0,
        is_reparse_point: bool = False,
        is_ads: bool = False,
        timestamp_utc_ns: Optional[int] = None,
    ) -> bytes:
        encoded = path.encode("utf-16-le")
        chars = len(encoded) // 2
        if chars == 0 or chars >= 512:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, f"Driver path length out of bounds: {chars}"
            )
        rec = CBinaryDriverRecordWire()
        rec.magic = PROTOCOL_MAGIC
        rec.protocol_version = PROTOCOL_VERSION
        rec.operation = operation
        rec.flags = flags
        rec.timestamp_utc_ns = timestamp_utc_ns or time.time_ns()
        rec.volume_serial = volume_serial
        rec.file_size_bytes = file_size_bytes
        rec.mtime_ns = mtime_ns
        rec.create_time_100ns = create_time_100ns
        rec.process_id = process_id
        rec.parent_process_id = parent_process_id
        rec.is_reparse_point = 1 if is_reparse_point else 0
        rec.is_ads = 1 if is_ads else 0
        rec.path_chars = chars
        for i in range(chars):
            rec.path_utf16[i] = struct.unpack_from("<H", encoded, i * 2)[0]
        return bytes(rec)

    @staticmethod
    def path_hash_utf16_ci(path: str) -> int:
        encoded = path.encode("utf-16-le", errors="strict")
        value = 14695981039346656037
        for offset in range(0, len(encoded), 2):
            code_unit = struct.unpack_from("<H", encoded, offset)[0]
            if 0x41 <= code_unit <= 0x5A:
                code_unit += 0x20
            value ^= code_unit & 0xFF
            value = (value * 1099511628211) & 0xFFFFFFFFFFFFFFFF
            value ^= (code_unit >> 8) & 0xFF
            value = (value * 1099511628211) & 0xFFFFFFFFFFFFFFFF
        return value

    @classmethod
    def encode_verdict_update(
        cls,
        *,
        path: str,
        action: int,
        policy_version: int,
        volume_serial: int = 0,
        file_size_bytes: int = 0,
        mtime_ns: int = 0,
        expires_at_tick_ms: int = 0,
        request_id: str = "verdict-update",
    ) -> bytes:
        upd = CBinaryKernelVerdictUpdate()
        upd.magic = 0x5644544E
        upd.path_hash = cls.path_hash_utf16_ci(path)
        upd.protocol_version = PROTOCOL_VERSION
        upd.policy_version = policy_version
        upd.volume_serial = volume_serial & 0xFFFFFFFFFFFFFFFF
        upd.file_size_bytes = file_size_bytes & 0xFFFFFFFFFFFFFFFF
        upd.mtime_ns = mtime_ns & 0xFFFFFFFFFFFFFFFF
        upd.action = action & 0xFFFFFFFF
        upd.expires_at_tick_ms = expires_at_tick_ms & 0xFFFFFFFF
        msg = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.VERDICT_UPDATE,
            payload_length=cls.VERDICT_UPDATE_SIZE,
            request_id=request_id,
            correlation_id="kernel-verdict",
            timestamp_utc_ns=time.time_ns(),
            payload={},
        )
        return cls.encode_ipc_message(msg, raw_payload=bytes(upd))

    @classmethod
    def encode_surface_policy_command(
        cls,
        *,
        action: SurfaceAction | int,
        surface_mask: SurfaceFlag | int = SurfaceFlag.NONE,
        policy_version: int = 2,
        request_id: str = "surface-cmd",
    ) -> bytes:
        act = int(action)
        mask = int(surface_mask)
        if act < int(SurfaceAction.DISABLE) or act > int(SurfaceAction.KILL_SWITCH):
            raise ProtocolValidationError(
                StatusCode.INVALID_TYPE, f"Invalid surface action: {act}"
            )
        if act != int(SurfaceAction.KILL_SWITCH):
            if mask == 0 or (mask & ~int(SurfaceFlag.ALL)) != 0:
                raise ProtocolValidationError(
                    StatusCode.POLICY_REJECTED, f"Invalid surface_mask: {mask:#x}"
                )
        cmd = CBinarySurfacePolicyCommand()
        cmd.magic = SURFACE_CFG_MAGIC
        cmd.protocol_version = PROTOCOL_VERSION
        cmd.policy_version = max(0, int(policy_version))
        cmd.surface_mask = mask & 0xFFFFFFFF
        cmd.action = act & 0xFFFFFFFF
        cmd.flags = 0
        cmd.reserved = 0
        msg = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.SURFACE_POLICY_UPDATE,
            payload_length=cls.SURFACE_CMD_SIZE,
            request_id=request_id,
            correlation_id="surface-policy",
            timestamp_utc_ns=time.time_ns(),
            payload={},
        )
        return cls.encode_ipc_message(msg, raw_payload=bytes(cmd))

    @classmethod
    def encode_ipc_message(
        cls,
        msg: DriverMessage,
        *,
        raw_payload: Optional[bytes] = None,
    ) -> bytes:
        validated = ProtocolValidator.validate_message(msg)
        cmsg = CBinaryIpcMessage()
        cmsg.header.magic = PROTOCOL_MAGIC
        cmsg.header.protocol_version = validated.protocol_version
        cmsg.header.message_type = _MESSAGE_TYPE_TO_INT[validated.message_type]
        cmsg.header.flags = validated.flags
        cmsg.header.status_code = _STATUS_CODE_TO_INT[validated.status_code]
        cmsg.header.timestamp_utc_ns = validated.timestamp_utc_ns
        cmsg.header.request_id = validated.request_id.encode("ascii")[: MAX_ID_CHARS - 1]
        cmsg.header.correlation_id = validated.correlation_id.encode("ascii")[: MAX_ID_CHARS - 1]

        if validated.file_identity is not None:
            cmsg.has_file_identity = 1
            cmsg.file_identity.volume_serial = validated.file_identity.volume_serial
            cmsg.file_identity.size_bytes = validated.file_identity.size_bytes
            cmsg.file_identity.mtime_ns = validated.file_identity.mtime_ns
            cmsg.file_identity.is_reparse_point = 1 if validated.file_identity.is_reparse_point else 0
            cmsg.file_identity.is_ads = 1 if validated.file_identity.is_ads else 0
            cmsg.file_identity.file_id = validated.file_identity.file_id.encode("ascii")[
                : MAX_ID_CHARS - 1
            ]
            path_bytes = validated.file_identity.path.encode("utf-8")
            if len(path_bytes) >= MAX_PATH_CHARS:
                raise ProtocolValidationError(
                    StatusCode.INVALID_LENGTH, "UTF-8 path exceeds MAX_PATH_CHARS"
                )
            cmsg.file_identity.path = path_bytes

        payload_bytes = (
            raw_payload
            if raw_payload is not None
            else (
                json.dumps(validated.payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
                if validated.payload
                else b""
            )
        )
        if len(payload_bytes) > MAX_PAYLOAD_BYTES:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, "Binary IPC payload exceeds MAX_PAYLOAD_BYTES"
            )
        cmsg.header.payload_length = len(payload_bytes)
        if payload_bytes:
            ctypes.memmove(cmsg.payload, payload_bytes, len(payload_bytes))
        return bytes(cmsg)

    @classmethod
    def encode_policy_push(
        cls,
        snapshot: PolicySnapshot,
        *,
        request_id: str = "pol-push-1",
    ) -> bytes:
        validated = ProtocolValidator.validate_policy_snapshot(snapshot, current_policy_version=1)
        csnap = CBinaryPolicySnapshot()
        csnap.protocol_version = validated.protocol_version
        csnap.policy_version = validated.policy_version
        csnap.mode = _POLICY_MODE_TO_INT[validated.mode]
        csnap.decision_deadline_ms = validated.decision_deadline_ms
        csnap.timeout_fallback = _FALLBACK_TO_INT[validated.timeout_fallback]
        csnap.cache_ttl_seconds = validated.cache_ttl_seconds
        csnap.enforce_known_malicious_only = 1
        msg = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.POLICY_SNAPSHOT_PUSH,
            payload_length=cls.POLICY_SIZE,
            request_id=request_id,
            correlation_id="policy-sync",
            timestamp_utc_ns=time.time_ns(),
            payload={},
        )
        return cls.encode_ipc_message(msg, raw_payload=bytes(csnap))

    @classmethod
    def decode_ipc_message(cls, raw: bytes) -> DriverMessage:
        if len(raw) != cls.IPC_MESSAGE_SIZE:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH,
                f"Expected {cls.IPC_MESSAGE_SIZE}-byte SentinelIpcMessage, got {len(raw)}",
            )
        cmsg = CBinaryIpcMessage.from_buffer_copy(raw)
        if cmsg.header.magic != PROTOCOL_MAGIC:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Invalid SentinelIpcMessage magic"
            )
        if cmsg.header.protocol_version != PROTOCOL_VERSION:
            raise ProtocolValidationError(
                StatusCode.INVALID_VERSION,
                f"Invalid binary protocol version: {cmsg.header.protocol_version}",
            )
        msg_type = _INT_TO_MESSAGE_TYPE.get(cmsg.header.message_type)
        if msg_type is None:
            raise ProtocolValidationError(
                StatusCode.INVALID_TYPE,
                f"Unknown binary message_type: {cmsg.header.message_type}",
            )
        status_code = _INT_TO_STATUS_CODE.get(cmsg.header.status_code)
        if status_code is None:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"Unknown binary status_code: {cmsg.header.status_code}",
            )
        plen = int(cmsg.header.payload_length)
        if plen > MAX_PAYLOAD_BYTES:
            raise ProtocolValidationError(
                StatusCode.INVALID_LENGTH, f"Binary payload_length too large: {plen}"
            )

        try:
            req_id = cls._decode_cstr(bytes(cmsg.header.request_id))
            corr_id = cls._decode_cstr(bytes(cmsg.header.correlation_id))
        except UnicodeDecodeError as exc:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Non-UTF-8 identifier in binary header"
            ) from exc

        file_identity: Optional[FileIdentity] = None
        if cmsg.has_file_identity == 1:
            try:
                file_id_str = cls._decode_cstr(bytes(cmsg.file_identity.file_id))
                path_str = cls._decode_cstr(bytes(cmsg.file_identity.path))
            except UnicodeDecodeError as exc:
                raise ProtocolValidationError(
                    StatusCode.MALFORMED_PAYLOAD, "Non-UTF-8 path or file_id"
                ) from exc
            file_identity = FileIdentity(
                path=path_str,
                volume_serial=int(cmsg.file_identity.volume_serial),
                file_id=file_id_str,
                size_bytes=int(cmsg.file_identity.size_bytes),
                mtime_ns=int(cmsg.file_identity.mtime_ns),
                is_reparse_point=bool(cmsg.file_identity.is_reparse_point),
                is_ads=bool(cmsg.file_identity.is_ads),
            )
        elif cmsg.has_file_identity != 0:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD, "Invalid has_file_identity flag"
            )

        payload_dict: dict[str, Any] = {}
        if msg_type == MessageType.HEALTH_REPORT and plen == cls.HEALTH_SIZE:
            raw_h = bytes(cmsg.payload[: cls.HEALTH_SIZE])
            ch = CBinaryServiceHealth.from_buffer_copy(raw_h)
            pol_mode = _INT_TO_POLICY_MODE.get(ch.policy_mode, PolicyMode.TELEMETRY_ONLY)
            payload_dict = ServiceHealth(
                service_running=bool(ch.service_running),
                driver_connected=bool(ch.driver_connected),
                engine_connected=bool(ch.engine_connected),
                queue_depth=int(ch.queue_depth),
                queue_capacity=int(ch.queue_capacity),
                active_policy_version=int(ch.active_policy_version),
                policy_mode=pol_mode,
                events_received=int(ch.events_received),
                events_dispatched=int(ch.events_dispatched),
                overflow_drops=int(ch.overflow_drops),
                rejected_messages=int(ch.rejected_messages),
                disconnect_count=int(ch.disconnect_count),
                timeout_fallbacks=int(ch.timeout_fallbacks),
            ).to_dict()
        elif (
            msg_type == MessageType.SURFACE_STATUS_REPORT
            and plen == cls.SURFACE_STATUS_SIZE
        ):
            raw_s = bytes(cmsg.payload[: cls.SURFACE_STATUS_SIZE])
            cs = CBinarySurfaceStatus.from_buffer_copy(raw_s)
            pol_mode = _INT_TO_POLICY_MODE.get(cs.active_mode, PolicyMode.TELEMETRY_ONLY)
            payload_dict = SurfaceStatus(
                protocol_version=int(cs.protocol_version),
                enabled_surfaces=int(cs.enabled_surfaces),
                kill_switch_active=bool(cs.kill_switch_active),
                policy_version=int(cs.policy_version),
                active_mode=pol_mode,
                decision_deadline_ms=int(cs.decision_deadline_ms),
                kill_switch_activations=int(cs.kill_switch_activations),
                hard_allowlist_bypasses=int(cs.hard_allowlist_bypasses),
                fail_open_fallbacks=int(cs.fail_open_fallbacks),
                driver_connected=False,
            ).to_dict()
        elif plen > 0 and msg_type != MessageType.POLICY_SNAPSHOT_PUSH:
            raw_p = bytes(cmsg.payload[:plen])
            if raw_p[:1] == b"{":
                try:
                    parsed = json.loads(raw_p.decode("utf-8"))
                    if isinstance(parsed, dict):
                        payload_dict = parsed
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ProtocolValidationError(
                        StatusCode.MALFORMED_PAYLOAD, f"Invalid JSON payload bytes: {exc}"
                    ) from exc

        msg = DriverMessage(
            protocol_version=int(cmsg.header.protocol_version),
            message_type=msg_type,
            payload_length=0 if not payload_dict else len(
                json.dumps(payload_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
            ),
            request_id=req_id,
            correlation_id=corr_id,
            timestamp_utc_ns=int(cmsg.header.timestamp_utc_ns),
            flags=int(cmsg.header.flags),
            status_code=status_code,
            file_identity=file_identity,
            payload=payload_dict,
        )
        return ProtocolValidator.validate_message(msg)


class NativeServiceTransport:
    """Abstract bidirectional binary transport to the native SentinelService host."""

    def __enter__(self) -> "NativeServiceTransport":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def connect(self) -> bool:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    def exchange(self, raw_request: bytes) -> bytes:
        raise NotImplementedError

    def submit_message(self, msg: DriverMessage) -> StatusCode:
        raw_req = BinaryProtocolCodec.encode_ipc_message(msg)
        raw_reply = self.exchange(raw_req)
        reply = BinaryProtocolCodec.decode_ipc_message(raw_reply)
        if reply.request_id != msg.request_id:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"IPC response request_id mismatch: expected {msg.request_id}, got {reply.request_id}",
            )
        return reply.status_code

    def poll_event(self) -> Optional[DriverMessage]:
        req_id = f"poll-{time.time_ns()}"
        req = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.EVENT_POLL,
            payload_length=0,
            request_id=req_id,
            correlation_id="engine-poll",
            timestamp_utc_ns=time.time_ns(),
        )
        raw_reply = self.exchange(BinaryProtocolCodec.encode_ipc_message(req))
        reply = BinaryProtocolCodec.decode_ipc_message(raw_reply)
        if reply.message_type == MessageType.EVENT_EMPTY:
            if reply.request_id != req_id:
                raise ProtocolValidationError(
                    StatusCode.MALFORMED_PAYLOAD,
                    "IPC EVENT_EMPTY response request_id mismatch",
                )
            return None
        if reply.message_type == MessageType.ERROR:
            raise ProtocolValidationError(
                reply.status_code,
                f"IPC EVENT_POLL rejected by service: {reply.status_code.value}",
            )
        if reply.message_type not in (
            MessageType.FILE_EVENT,
            MessageType.PROCESS_EVENT,
            MessageType.MOCK_EVENT,
        ):
            raise ProtocolValidationError(
                StatusCode.INVALID_TYPE,
                f"Unexpected response type for EVENT_POLL: {reply.message_type.value}",
            )
        return reply

    def push_policy(self, snapshot: PolicySnapshot) -> StatusCode:
        req_id = f"pol-{time.time_ns()}"
        raw_req = BinaryProtocolCodec.encode_policy_push(
            snapshot, request_id=req_id
        )
        raw_reply = self.exchange(raw_req)
        reply = BinaryProtocolCodec.decode_ipc_message(raw_reply)
        if reply.request_id != req_id:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"IPC policy push request_id mismatch: expected {req_id}, got {reply.request_id}",
            )
        return reply.status_code

    def push_verdict_update(
        self,
        *,
        path: str,
        action: int,
        policy_version: int,
        volume_serial: int = 0,
        file_size_bytes: int = 0,
        mtime_ns: int = 0,
    ) -> StatusCode:
        req_id = f"verdict-{time.time_ns()}"
        raw_req = BinaryProtocolCodec.encode_verdict_update(
            path=path,
            action=action,
            policy_version=policy_version,
            volume_serial=volume_serial,
            file_size_bytes=file_size_bytes,
            mtime_ns=mtime_ns,
            request_id=req_id,
        )
        raw_reply = self.exchange(raw_req)
        reply = BinaryProtocolCodec.decode_ipc_message(raw_reply)
        if reply.request_id != req_id:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"IPC verdict update request_id mismatch: expected {req_id}, got {reply.request_id}",
            )
        return reply.status_code

    def query_health(self) -> tuple[StatusCode, Optional[ServiceHealth]]:
        req_id = f"health-{time.time_ns()}"
        req = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.HEALTH_QUERY,
            payload_length=0,
            request_id=req_id,
            correlation_id="health-check",
            timestamp_utc_ns=time.time_ns(),
        )
        raw_reply = self.exchange(BinaryProtocolCodec.encode_ipc_message(req))
        reply = BinaryProtocolCodec.decode_ipc_message(raw_reply)
        if reply.request_id != req_id:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"IPC health query request_id mismatch: expected {req_id}, got {reply.request_id}",
            )
        if reply.message_type != MessageType.HEALTH_REPORT or not reply.payload:
            return reply.status_code, None
        p = reply.payload
        health = ServiceHealth(
            service_running=bool(p["service_running"]),
            driver_connected=bool(p["driver_connected"]),
            engine_connected=bool(p["engine_connected"]),
            queue_depth=int(p["queue_depth"]),
            queue_capacity=int(p["queue_capacity"]),
            active_policy_version=int(p["active_policy_version"]),
            policy_mode=PolicyMode(p["policy_mode"]),
            events_received=int(p["events_received"]),
            events_dispatched=int(p["events_dispatched"]),
            overflow_drops=int(p["overflow_drops"]),
            rejected_messages=int(p["rejected_messages"]),
            disconnect_count=int(p["disconnect_count"]),
            timeout_fallbacks=int(p["timeout_fallbacks"]),
        )
        return reply.status_code, health

    def send_surface_command(
        self,
        *,
        action: SurfaceAction | int,
        surface_mask: SurfaceFlag | int = SurfaceFlag.NONE,
        policy_version: int = 2,
    ) -> tuple[StatusCode, Optional[SurfaceStatus]]:
        req_id = f"surf-{time.time_ns()}"
        raw_req = BinaryProtocolCodec.encode_surface_policy_command(
            action=action,
            surface_mask=surface_mask,
            policy_version=policy_version,
            request_id=req_id,
        )
        raw_reply = self.exchange(raw_req)
        reply = BinaryProtocolCodec.decode_ipc_message(raw_reply)
        if reply.request_id != req_id:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"IPC surface command request_id mismatch: expected {req_id}, got {reply.request_id}",
            )
        if reply.message_type != MessageType.SURFACE_STATUS_REPORT or not reply.payload:
            return reply.status_code, None
        return reply.status_code, _surface_status_from_payload(reply.payload)

    def query_surface_status(self) -> tuple[StatusCode, Optional[SurfaceStatus]]:
        req_id = f"surfq-{time.time_ns()}"
        req = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=MessageType.SURFACE_STATUS_QUERY,
            payload_length=0,
            request_id=req_id,
            correlation_id="surface-query",
            timestamp_utc_ns=time.time_ns(),
        )
        raw_reply = self.exchange(BinaryProtocolCodec.encode_ipc_message(req))
        reply = BinaryProtocolCodec.decode_ipc_message(raw_reply)
        if reply.request_id != req_id:
            raise ProtocolValidationError(
                StatusCode.MALFORMED_PAYLOAD,
                f"IPC surface query request_id mismatch: expected {req_id}, got {reply.request_id}",
            )
        if reply.message_type != MessageType.SURFACE_STATUS_REPORT or not reply.payload:
            return reply.status_code, None
        return reply.status_code, _surface_status_from_payload(reply.payload)


def _surface_status_from_payload(payload: dict[str, Any]) -> SurfaceStatus:
    mode_raw = payload.get("active_mode", PolicyMode.TELEMETRY_ONLY.value)
    try:
        mode = PolicyMode(mode_raw)
    except ValueError:
        mode = PolicyMode.TELEMETRY_ONLY
    return SurfaceStatus(
        protocol_version=int(payload.get("protocol_version", PROTOCOL_VERSION)),
        enabled_surfaces=int(payload.get("enabled_surfaces", 0)),
        kill_switch_active=bool(payload.get("kill_switch_active", False)),
        policy_version=int(payload.get("policy_version", 1)),
        active_mode=mode,
        decision_deadline_ms=int(payload.get("decision_deadline_ms", DEFAULT_DEADLINE_MS)),
        kill_switch_activations=int(payload.get("kill_switch_activations", 0)),
        hard_allowlist_bypasses=int(payload.get("hard_allowlist_bypasses", 0)),
        fail_open_fallbacks=int(payload.get("fail_open_fallbacks", 0)),
        driver_connected=bool(payload.get("driver_connected", False)),
    )


def _configure_kernel32(kernel32: Any) -> Any:
    """Attach explicit 64-bit-safe Win32 API ctypes signatures to kernel32 functions."""
    if getattr(kernel32, "_sentinel_configured", False):
        return kernel32

    lpdword = ctypes.POINTER(ctypes.c_uint32)

    if hasattr(kernel32, "CreateFileW"):
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        kernel32.CreateFileW.restype = ctypes.c_void_p

    if hasattr(kernel32, "WaitNamedPipeW"):
        kernel32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        kernel32.WaitNamedPipeW.restype = ctypes.c_int32

    if hasattr(kernel32, "GetLastError"):
        kernel32.GetLastError.argtypes = []
        kernel32.GetLastError.restype = ctypes.c_uint32

    if hasattr(kernel32, "SetNamedPipeHandleState"):
        kernel32.SetNamedPipeHandleState.argtypes = [
            ctypes.c_void_p,
            lpdword,
            lpdword,
            lpdword,
        ]
        kernel32.SetNamedPipeHandleState.restype = ctypes.c_int32

    if hasattr(kernel32, "WriteFile"):
        kernel32.WriteFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            lpdword,
            ctypes.c_void_p,
        ]
        kernel32.WriteFile.restype = ctypes.c_int32

    if hasattr(kernel32, "ReadFile"):
        kernel32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            lpdword,
            ctypes.c_void_p,
        ]
        kernel32.ReadFile.restype = ctypes.c_int32

    if hasattr(kernel32, "CloseHandle"):
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int32

    if hasattr(kernel32, "WaitForSingleObject"):
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel32.WaitForSingleObject.restype = ctypes.c_uint32

    try:
        setattr(kernel32, "_sentinel_configured", True)
    except AttributeError:
        pass
    return kernel32


class Win32NamedPipeTransport(NativeServiceTransport):
    """Real Win32 Named Pipe client speaking SentinelIpcMessage binary structs to \\\\.\\pipe\\SentinelCoreIPC."""

    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _OPEN_EXISTING = 3
    _PIPE_READMODE_MESSAGE = 0x00000002
    _SECURITY_SQOS_PRESENT = 0x00100000
    _SECURITY_IDENTIFICATION = 0x00010000
    _ERROR_PIPE_BUSY = 231
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _IO_TIMEOUT_MS = 5000

    def __init__(
        self,
        pipe_name: str = r"\\.\pipe\SentinelCoreIPC",
        *,
        kernel32: Any = None,
        busy_wait_ms: int = 1000,
    ) -> None:
        self.pipe_name = pipe_name
        self._lock = threading.Lock()
        self._handle: Any = None
        self._custom_kernel32 = kernel32
        self._busy_wait_ms = max(50, int(busy_wait_ms))
        if kernel32 is not None:
            _configure_kernel32(kernel32)

    def _get_kernel32(self) -> Any:
        if self._custom_kernel32 is not None:
            return _configure_kernel32(self._custom_kernel32)
        if sys.platform != "win32":
            return None
        return _configure_kernel32(ctypes.windll.kernel32)

    def connect(self) -> bool:
        kernel32 = self._get_kernel32()
        if kernel32 is None:
            return False
        with self._lock:
            if self._handle is not None:
                return True
            handle = None
            for attempt in range(3):
                handle = kernel32.CreateFileW(
                    self.pipe_name,
                    self._GENERIC_READ | self._GENERIC_WRITE,
                    0,
                    None,
                    self._OPEN_EXISTING,
                    self._SECURITY_SQOS_PRESENT | self._SECURITY_IDENTIFICATION,
                    None,
                )
                if handle is not None and handle != 0 and handle != self._INVALID_HANDLE_VALUE:
                    break
                err = (
                    kernel32.GetLastError()
                    if hasattr(kernel32, "GetLastError")
                    else 0
                )
                if (
                    attempt < 2
                    and err == self._ERROR_PIPE_BUSY
                    and hasattr(kernel32, "WaitNamedPipeW")
                ):
                    if kernel32.WaitNamedPipeW(self.pipe_name, self._busy_wait_ms):
                        continue
                return False

            if handle is None or handle == 0 or handle == self._INVALID_HANDLE_VALUE:
                return False

            mode = ctypes.c_uint32(self._PIPE_READMODE_MESSAGE)
            if not kernel32.SetNamedPipeHandleState(handle, ctypes.byref(mode), None, None):
                kernel32.CloseHandle(handle)
                return False
            self._handle = handle
            return True

    def close(self) -> None:
        kernel32 = self._get_kernel32()
        with self._lock:
            if self._handle is not None and kernel32 is not None:
                kernel32.CloseHandle(self._handle)
            self._handle = None

    def exchange(self, raw_request: bytes) -> bytes:
        kernel32 = self._get_kernel32()
        if kernel32 is None:
            raise ProtocolValidationError(
                StatusCode.DISCONNECTED, "Win32 Named Pipe requires Windows"
            )
        if self._handle is None and not self.connect():
            raise ProtocolValidationError(
                StatusCode.DISCONNECTED, f"Cannot connect to pipe {self.pipe_name}"
            )
        with self._lock:
            written = ctypes.c_uint32(0)
            req_buf = (ctypes.c_uint8 * len(raw_request)).from_buffer_copy(raw_request)
            if not kernel32.WriteFile(
                self._handle,
                req_buf,
                len(raw_request),
                ctypes.byref(written),
                None,
            ) or written.value != len(raw_request):
                kernel32.CloseHandle(self._handle)
                self._handle = None
                raise ProtocolValidationError(StatusCode.DISCONNECTED, "Pipe write failed")

            resp_size = BinaryProtocolCodec.IPC_MESSAGE_SIZE
            resp_buf = (ctypes.c_uint8 * resp_size)()
            read_total = 0
            while read_total < resp_size:
                if hasattr(kernel32, "WaitForSingleObject"):
                    wait_rc = kernel32.WaitForSingleObject(self._handle, self._IO_TIMEOUT_MS)
                    if wait_rc != 0:  # WAIT_TIMEOUT / WAIT_FAILED — never block indefinitely
                        kernel32.CloseHandle(self._handle)
                        self._handle = None
                        raise ProtocolValidationError(
                            StatusCode.TIMEOUT_FALLBACK,
                            f"Pipe read wait failed (rc={wait_rc}) after {self._IO_TIMEOUT_MS} ms",
                        )
                chunk_read = ctypes.c_uint32(0)
                ok = kernel32.ReadFile(
                    self._handle,
                    ctypes.byref(resp_buf, read_total),
                    resp_size - read_total,
                    ctypes.byref(chunk_read),
                    None,
                )
                if not ok or chunk_read.value == 0:
                    kernel32.CloseHandle(self._handle)
                    self._handle = None
                    raise ProtocolValidationError(StatusCode.DISCONNECTED, "Pipe read failed")
                read_total += chunk_read.value
            return bytes(resp_buf)


class UnixDomainServiceTransport(NativeServiceTransport):
    """POSIX AF_UNIX stream transport speaking identical SentinelIpcMessage binary structs."""

    def __init__(self, socket_path: str | Path, *, timeout_seconds: float = 5.0) -> None:
        self.socket_path = str(socket_path)
        self.timeout_seconds = timeout_seconds
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None

    def connect(self) -> bool:
        if not hasattr(socket, "AF_UNIX"):
            return False
        with self._lock:
            if self._sock is not None:
                return True
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout_seconds)
            try:
                sock.connect(self.socket_path)
            except OSError:
                sock.close()
                return False
            self._sock = sock
            return True

    def close(self) -> None:
        with self._lock:
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None

    def exchange(self, raw_request: bytes) -> bytes:
        if self._sock is None and not self.connect():
            raise ProtocolValidationError(
                StatusCode.DISCONNECTED, f"Cannot connect to Unix socket {self.socket_path}"
            )
        with self._lock:
            assert self._sock is not None
            try:
                self._sock.sendall(raw_request)
                expected = BinaryProtocolCodec.IPC_MESSAGE_SIZE
                chunks: list[bytes] = []
                received = 0
                while received < expected:
                    part = self._sock.recv(expected - received)
                    if not part:
                        raise OSError("EOF from native service socket")
                    chunks.append(part)
                    received += len(part)
                return b"".join(chunks)
            except OSError as exc:
                self._sock.close()
                self._sock = None
                raise ProtocolValidationError(
                    StatusCode.DISCONNECTED, f"IPC socket disconnect: {exc}"
                ) from exc


class WindowsNamedPipeClient(Win32NamedPipeTransport):
    """Backward-compatible alias exposing Win32 Named Pipe RPC methods."""

    def query_health_dict(self) -> tuple[StatusCode, Optional[dict[str, Any]]]:
        try:
            status, health = self.query_health()
            return status, (health.to_dict() if health is not None else None)
        except ProtocolValidationError as exc:
            return exc.status_code, None


class EventSequenceTracker:
    """Tracks deterministic event IDs, monotonic sequences, replay detection, and loss gaps."""

    def __init__(self, *, max_seen_ids: int = 4096) -> None:
        self._lock = threading.Lock()
        self._max_seen_ids = max(64, int(max_seen_ids))
        self._seen_order: deque[str] = deque()
        self._seen_ids: set[str] = set()
        self._last_sequence_by_stream: dict[str, int] = {}
        self.delivered_events = 0
        self.duplicate_events = 0
        self.replay_rejections = 0
        self.sequence_gaps = 0
        self.event_loss_count = 0
        self.reconciliations_triggered = 0
        self.reconciliation_needed = False
        self.last_reconciliation_reason: Optional[str] = None
        self.last_error: Optional[str] = None

    @staticmethod
    def compute_event_id(msg: DriverMessage) -> str:
        explicit = msg.payload.get("event_id") if isinstance(msg.payload, dict) else None
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()[:64]
        seq_part = (
            str(msg.payload.get("sequence"))
            if isinstance(msg.payload, dict) and "sequence" in msg.payload
            else ""
        )
        path_part = msg.file_identity.path if msg.file_identity is not None else ""
        seed = (
            f"{msg.message_type.value}|{msg.request_id}|{msg.correlation_id}|"
            f"{msg.timestamp_utc_ns}|{path_part}|{seq_part}"
        )
        return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:24]

    def observe(
        self,
        msg: DriverMessage,
        *,
        reject_replays: bool = False,
    ) -> tuple[bool, str, str]:
        """Validate event uniqueness/sequence order. Returns ``(accepted, event_id, reason)``."""
        event_id = self.compute_event_id(msg)
        payload = msg.payload if isinstance(msg.payload, dict) else {}
        seq_raw = payload.get("sequence")
        has_seq = isinstance(seq_raw, int) and not isinstance(seq_raw, bool) and seq_raw >= 0
        stream_key = str(payload.get("stream_id") or msg.correlation_id or "default")

        with self._lock:
            is_dup = event_id in self._seen_ids
            if is_dup:
                self.duplicate_events += 1
                if reject_replays or "event_id" in payload or has_seq:
                    self.replay_rejections += 1
                    self.last_error = f"Replay detected for event_id={event_id}"
                    return False, event_id, self.last_error

            if has_seq:
                seq = int(seq_raw)
                prev = self._last_sequence_by_stream.get(stream_key)
                if prev is not None:
                    if seq <= prev:
                        self.replay_rejections += 1
                        self.last_error = (
                            f"Out-of-order/replay sequence {seq} <= {prev} on stream {stream_key}"
                        )
                        return False, event_id, self.last_error
                    if seq > prev + 1:
                        gap = seq - prev - 1
                        self.sequence_gaps += 1
                        self.event_loss_count += gap
                        self.reconciliations_triggered += 1
                        self.reconciliation_needed = True
                        self.last_reconciliation_reason = (
                            f"sequence_gap:{stream_key}:{prev + 1}..{seq - 1}"
                        )
                self._last_sequence_by_stream[stream_key] = seq

            if not is_dup:
                self._seen_ids.add(event_id)
                self._seen_order.append(event_id)
                while len(self._seen_order) > self._max_seen_ids:
                    evicted = self._seen_order.popleft()
                    self._seen_ids.discard(evicted)

            self.delivered_events += 1
            return True, event_id, "ok"

    def record_loss(self, lost: int, *, reason: str) -> None:
        if lost <= 0:
            return
        with self._lock:
            self.event_loss_count += int(lost)
            self.reconciliations_triggered += 1
            self.reconciliation_needed = True
            self.last_reconciliation_reason = reason

    def record_reconnect(self, reason: str = "transport_reconnect") -> None:
        with self._lock:
            self.reconciliations_triggered += 1
            self.reconciliation_needed = True
            self.last_reconciliation_reason = reason

    def mark_reconciled(self) -> None:
        with self._lock:
            self.reconciliation_needed = False

    def record_error(self, message: str) -> None:
        with self._lock:
            self.last_error = message

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "delivered_events": self.delivered_events,
                "duplicate_events": self.duplicate_events,
                "replay_rejections": self.replay_rejections,
                "sequence_gaps": self.sequence_gaps,
                "event_loss_count": self.event_loss_count,
                "reconciliations_triggered": self.reconciliations_triggered,
                "reconciliation_needed": self.reconciliation_needed,
                "last_reconciliation_reason": self.last_reconciliation_reason,
                "last_error": self.last_error,
                "tracked_streams": len(self._last_sequence_by_stream),
            }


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
        root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[3]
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
        return WindowsNamedPipeTransport()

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
                    else WindowsNamedPipeTransport()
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
