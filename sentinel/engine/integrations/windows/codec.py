"""Windows service binary IPC ctypes wire definitions and codec.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import ctypes
import json
import struct
import time
from typing import Any, Optional

from sentinel.engine.integrations.windows.protocol import (
    DEFAULT_DEADLINE_MS,
    DriverMessage,
    EventFlag,
    FileIdentity,
    MAX_FRAME_BYTES,
    MAX_ID_CHARS,
    MAX_PATH_CHARS,
    MAX_PAYLOAD_BYTES,
    MessageType,
    PROTOCOL_MAGIC,
    PROTOCOL_VERSION,
    PolicyMode,
    PolicySnapshot,
    ProtocolValidationError,
    ProtocolValidator,
    SURFACE_CFG_MAGIC,
    ServiceHealth,
    StatusCode,
    SurfaceAction,
    SurfaceFlag,
    SurfaceStatus,
    TimeoutFallback,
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

