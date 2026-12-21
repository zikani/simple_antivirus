"""Loopback-only clamd-compatible TCP protocol server for Sentinel Core (MIT KicomAV pattern)."""

from __future__ import annotations

import logging
from pathlib import Path
import socket
import socketserver
import struct
import threading
from typing import Optional

from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import ScanProfile, ScanRequest

logger = logging.getLogger("sentinel.service.clamd")

DEFAULT_CLAMD_PORT = 3311
MAX_CLAMD_STREAM_BYTES = 16 * 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _read_command_line(sock: socket.socket, max_len: int = 8192) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < max_len:
        ch = sock.recv(1)
        if not ch:
            break
        if ch in (b"\n", b"\x00"):
            break
        if ch != b"\r":
            chunks.append(ch)
            total += 1
    return b"".join(chunks)


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Client disconnected while reading framed payload.")
        buf.extend(chunk)
    return bytes(buf)


def format_clamd_scan_reply(label: str, threat_name: Optional[str], error: Optional[str] = None) -> str:
    if error:
        return f"{label}: {error} ERROR"
    if threat_name:
        return f"{label}: {threat_name} FOUND"
    return f"{label}: OK"


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ClamdCompatServer:
    """
    Bounded loopback-only ``clamd``-compatible protocol daemon supporting:
    - ``PING`` -> ``PONG``
    - ``VERSION`` -> ``SentinelCore <version>``
    - ``SCAN <path>`` (symlink-safe single-file scan)
    - ``INSTREAM`` -> bounded chunked stream scanned via ``engine.scan_buffer``
    """

    def __init__(
        self,
        engine: SentinelEngine,
        *,
        host: str = "127.0.0.1",
        port: int = DEFAULT_CLAMD_PORT,
        max_stream_bytes: int = MAX_CLAMD_STREAM_BYTES,
    ) -> None:
        if host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"ClamdCompatServer binds to loopback only (got {host!r})."
            )
        self.engine = engine
        self.host = host
        self.port = int(port)
        self.max_stream_bytes = max(1024, min(MAX_CLAMD_STREAM_BYTES, int(max_stream_bytes)))
        self._server: Optional[_ThreadedTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def bound_port(self) -> int:
        if self._server is not None:
            return int(self._server.server_address[1])
        return self.port

    def start(self) -> None:
        if self._server is not None:
            return
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(15.0)
                line = _read_command_line(self.request)
                if not line:
                    return
                if line.startswith(b"z"):
                    line = line[1:]
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    return

                cmd_upper = text.upper()
                if cmd_upper == "PING":
                    self.request.sendall(b"PONG\n")
                    return

                if cmd_upper == "VERSION":
                    def_ver = parent.engine.get_definition_health().get("version", "unknown")
                    self.request.sendall(
                        f"SentinelCore {ENGINE_VERSION} / DB {def_ver}\n".encode("utf-8")
                    )
                    return

                if cmd_upper == "INSTREAM":
                    buf = bytearray()
                    while True:
                        hdr = _read_exact(self.request, 4)
                        (chunk_len,) = struct.unpack("!I", hdr)
                        if chunk_len == 0:
                            break
                        if len(buf) + chunk_len > parent.max_stream_bytes:
                            self.request.sendall(b"INSTREAM size limit exceeded. ERROR\n")
                            return
                        buf.extend(_read_exact(self.request, chunk_len))

                    res = parent.engine.scan_buffer(
                        bytes(buf),
                        filename="clamd_instream.bin",
                        source="clamd",
                    )
                    threat = None
                    if res.verdict.value in ("malicious", "suspicious", "test_artifact"):
                        threat = (
                            res.evidence[0].identifier if res.evidence else res.verdict.value
                        )
                    reply = format_clamd_scan_reply("stream", threat)
                    self.request.sendall((reply + "\n").encode("utf-8"))
                    return

                if text.startswith("SCAN ") or text.startswith("CONTSCAN "):
                    raw_path = text.split(" ", 1)[1].strip()
                    p = Path(raw_path)
                    if (
                        not raw_path
                        or "\x00" in raw_path
                        or not p.exists()
                        or p.is_symlink()
                        or not p.is_file()
                    ):
                        reply = format_clamd_scan_reply(
                            raw_path or "path", None, error="Invalid or missing regular file path."
                        )
                        self.request.sendall((reply + "\n").encode("utf-8"))
                        return
                    scan_res = parent.engine.scan(
                        ScanRequest(target=p, profile=ScanProfile.CUSTOM, max_workers=1)
                    )
                    if not scan_res.files:
                        reply = format_clamd_scan_reply(
                            str(p), None, error="Inspection produced no result."
                        )
                    else:
                        item = scan_res.files[0]
                        if not item.inspection_complete:
                            reply = format_clamd_scan_reply(
                                str(p), None, error=item.reason or "Incomplete scan."
                            )
                        elif item.verdict.value in ("malicious", "suspicious", "test_artifact"):
                            threat = (
                                item.evidence[0].identifier
                                if item.evidence
                                else item.verdict.value
                            )
                            reply = format_clamd_scan_reply(str(p), threat)
                        else:
                            reply = format_clamd_scan_reply(str(p), None)
                    self.request.sendall((reply + "\n").encode("utf-8"))
                    return

                self.request.sendall(b"UNKNOWN COMMAND ERROR\n")

        self._server = _ThreadedTCPServer((self.host, self.port), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True, name="SentinelClamdCompat"
        )
        self._thread.start()
        logger.info("ClamdCompatServer listening on %s:%d", self.host, self.bound_port)

    def stop(self) -> None:
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
