"""Windows service IPC protocol constants, enums, dataclasses, and validator.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import threading
import time
from dataclasses import asdict, dataclass, field
from enum import Enum, IntFlag
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.errors import SentinelEngineError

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

