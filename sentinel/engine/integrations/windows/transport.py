"""Windows service IPC transports (Named Pipe, Unix socket) and sequence tracking.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import socket
import struct
import sys
import threading
import time
from collections import deque
from typing import Any, Optional

from sentinel.engine.integrations.windows.codec import (
    BinaryProtocolCodec,
    CBinaryKernelVerdictUpdate,
    CBinarySurfacePolicyCommand,
    CBinarySurfaceStatus,
)
from sentinel.engine.integrations.windows.protocol import (
    DEFAULT_DEADLINE_MS,
    DriverMessage,
    EventFlag,
    MAX_FRAME_BYTES,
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

