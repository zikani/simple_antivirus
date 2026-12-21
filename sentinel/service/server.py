"""Authenticated local REST daemon server exposing Sentinel Core v1 API endpoints."""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import socket
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import ENGINE_VERSION
import re
from sentinel.engine.errors import (
    RollbackProtectionError,
    SignatureVerificationError,
    UpdateError,
    ValidationError,
)
from sentinel.engine.models import ScanProfile
from sentinel.engine.response.quarantine import (
    QuarantineError,
    RecoverableQuarantineService,
)
from sentinel.engine.response.tamper import TamperLockError
from sentinel.engine.scanning.usb_monitor import (
    USBDeviceInfo,
    USBMassStorageDaemon,
    USBScanPolicy,
)
from sentinel.service.job_manager import QueueFullError, ScanJobManager
from sentinel.utils.paths import quarantine_dir

logger = logging.getLogger("sentinel.service.http")

MAX_REQUEST_BODY_BYTES = 1024 * 1024
MAX_SCAN_BUFFER_BYTES = MAX_REQUEST_BODY_BYTES
MAX_KEY_FILE_BYTES = 64 * 1024
MAX_SCAN_WORKERS = 16
MAX_PATH_CHARS = 4096
MAX_FILENAME_CHARS = 256
_SAFE_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_ALLOWED_TAMPER_ACTIONS = frozenset({"status", "enable", "disable", "verify"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_valid_resource_id(value: str) -> bool:
    return bool(_SAFE_RESOURCE_ID_RE.fullmatch(value or ""))


def _validate_optional_bool(body: dict[str, Any], key: str, default: bool) -> bool:
    if key not in body:
        return default
    val = body[key]
    if not isinstance(val, bool):
        raise ValueError(f"Field '{key}' must be a boolean")
    return val


def _validate_optional_int(
    body: dict[str, Any], key: str, default: int, *, min_val: int, max_val: int
) -> int:
    if key not in body:
        return default
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Field '{key}' must be an integer")
    if val < min_val or val > max_val:
        raise ValueError(f"Field '{key}' must be between {min_val} and {max_val}")
    return val


def _validate_text_field(
    val: Any,
    *,
    field: str,
    max_len: int,
    allow_empty: bool = False,
) -> str:
    if not isinstance(val, str):
        raise ValueError(f"Field '{field}' must be a string")
    if "\x00" in val:
        raise ValueError(f"Field '{field}' contains invalid null byte")
    if len(val) > max_len:
        raise ValueError(f"Field '{field}' exceeds maximum length of {max_len}")
    if not allow_empty and not val.strip():
        raise ValueError(f"Field '{field}' cannot be empty")
    return val


def _make_handler_class(service: SentinelLocalService) -> type[BaseHTTPRequestHandler]:
    class SentinelRequestHandler(BaseHTTPRequestHandler):
        server_version = f"SentinelCore/{ENGINE_VERSION}"

        def setup(self) -> None:
            super().setup()
            try:
                self.connection.settimeout(15.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("HTTP %s - " + format, self.address_string(), *args)

        def _drain_pending_unread(self, max_bytes: int = 65536) -> None:
            """Drain already-buffered/in-flight request bytes after half-close to prevent TCP RST."""
            sock = getattr(self, "connection", None)
            if sock is None:
                return
            try:
                prev_timeout = sock.gettimeout()
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                sock.settimeout(0.05)
                drained = 0
                try:
                    while drained < max_bytes:
                        chunk = sock.recv(min(4096, max_bytes - drained))
                        if not chunk:
                            break
                        drained += len(chunk)
                except (BlockingIOError, TimeoutError, InterruptedError, OSError):
                    pass
                finally:
                    try:
                        sock.settimeout(prev_timeout)
                    except OSError:
                        pass
            except OSError:
                pass

        def _send_json(
            self,
            status: int,
            payload: Any,
            *,
            extra_headers: Optional[dict[str, str]] = None,
            close_conn: bool = False,
        ) -> None:
            if close_conn:
                self.close_connection = True
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if close_conn:
                self.send_header("Connection", "close")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            if close_conn:
                self._drain_pending_unread()

        def _check_auth(self) -> bool:
            auth_header = self.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth_header.startswith(prefix):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return False
            token = auth_header[len(prefix) :].strip()
            if not token or len(token) > 512 or not hmac.compare_digest(token, service.auth_token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return False
            return True

        def _read_json_body(self) -> Optional[dict[str, Any]]:
            transfer_encoding = self.headers.get("Transfer-Encoding", "").strip()
            if transfer_encoding:
                self._send_json(
                    HTTPStatus.LENGTH_REQUIRED,
                    {"error": "Transfer-Encoding is not supported; provide fixed Content-Length"},
                    close_conn=True,
                )
                return None

            raw_len = self.headers.get("Content-Length", "0").strip()
            if not raw_len.isdigit():
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Invalid Content-Length"},
                    close_conn=True,
                )
                return None
            content_len = int(raw_len)
            if content_len < 0 or content_len > MAX_REQUEST_BODY_BYTES:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"error": f"Request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"},
                    close_conn=True,
                )
                return None
            if content_len == 0:
                return {}
            raw_bytes = self.rfile.read(content_len)
            if len(raw_bytes) != content_len:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Truncated request body"})
                return None
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return None
            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
                return None
            return parsed

        def _handle_unsupported_method(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path != "/api/v1/health":
                if not self._check_auth():
                    return
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": f"Method {self.command} not allowed"},
                extra_headers={"Allow": "GET, POST"},
            )

        def do_PUT(self) -> None:
            self._handle_unsupported_method()

        def do_DELETE(self) -> None:
            self._handle_unsupported_method()

        def do_PATCH(self) -> None:
            self._handle_unsupported_method()

        def do_OPTIONS(self) -> None:
            self._handle_unsupported_method()

        def do_HEAD(self) -> None:
            self._handle_unsupported_method()

        def do_GET(self) -> None:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/api/v1/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "engine_version": ENGINE_VERSION,
                    },
                )
                return

            if not self._check_auth():
                return

            if path == "/api/v1/status":
                self._send_json(HTTPStatus.OK, service.get_status_payload())
                return

            if path.startswith("/api/v1/scans/"):
                scan_id = path[len("/api/v1/scans/") :]
                if not _is_valid_resource_id(scan_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid scan_id format"})
                    return
                job = service.jobs.get(scan_id)
                if job is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Scan job not found"})
                    return
                self._send_json(HTTPStatus.OK, job.to_dict())
                return

            if path == "/api/v1/scans":
                self._send_json(HTTPStatus.OK, {"scans": service.jobs.list_jobs()})
                return

            if path == "/api/v1/threats":
                self._send_json(HTTPStatus.OK, {"threats": service.jobs.list_threats()})
                return

            if path == "/api/v1/definitions":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "health": service.engine.get_definition_health(),
                        "audit": service.engine.audit_definitions(),
                        "history": service.engine.get_update_history(limit=20),
                    },
                )
                return

            if path == "/api/v1/quarantine":
                items = service.list_quarantine()
                self._send_json(HTTPStatus.OK, {"items": items, "count": len(items)})
                return

            if path == "/api/v1/usb/status":
                self._send_json(HTTPStatus.OK, service.usb_monitor.status())
                return

            if path == "/api/v1/security/self-defense":
                self._send_json(HTTPStatus.OK, service.engine.get_self_defense_status())
                return

            if path in ("/api/v1/security/windows-center", "/api/v1/windows/status"):
                from sentinel.engine.integrations.windows_security_center import (
                    WindowsSecurityCenterBridge,
                )

                self._send_json(
                    HTTPStatus.OK,
                    WindowsSecurityCenterBridge().query_status().to_dict(),
                )
                return

            if path == "/api/v1/windows/capabilities":
                from sentinel.engine.integrations.windows_security_center import (
                    WindowsSecurityIntegration,
                )

                self._send_json(
                    HTTPStatus.OK,
                    WindowsSecurityIntegration().query_capabilities().to_dict(),
                )
                return

            if path == "/api/v1/protection/health":
                self._send_json(
                    HTTPStatus.OK,
                    service.engine.get_unified_protection_status().to_dict(),
                )
                return

            if path == "/api/v1/capabilities":
                self._send_json(
                    HTTPStatus.OK,
                    service.engine.get_capabilities(include_windows_diagnostics=False),
                )
                return

            if path == "/api/v1/timeline":
                qs = parse_qs(urlparse(self.path).query)
                limit = 100
                if "limit" in qs and qs["limit"]:
                    raw_lim = qs["limit"][0].strip()
                    if not raw_lim.isdigit():
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Query 'limit' must be an integer"})
                        return
                    limit = int(raw_lim)
                    if limit < 1 or limit > 500:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Query 'limit' must be between 1 and 500"})
                        return
                severity = qs.get("severity", [None])[0]
                stage = qs.get("stage", [None])[0]
                self._send_json(
                    HTTPStatus.OK,
                    service.engine.get_incident_timeline(
                        limit=limit,
                        severity=severity,
                        stage=stage,
                    ),
                )
                return

            if path == "/api/v1/diagnostics":
                qs = parse_qs(urlparse(self.path).query)
                timeline_limit = 25
                if "timeline_limit" in qs and qs["timeline_limit"]:
                    raw_lim = qs["timeline_limit"][0].strip()
                    if not raw_lim.isdigit():
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Query 'timeline_limit' must be an integer"})
                        return
                    timeline_limit = int(raw_lim)
                    if timeline_limit < 1 or timeline_limit > 200:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "Query 'timeline_limit' must be between 1 and 200"},
                        )
                        return
                items = service.list_quarantine()
                self._send_json(
                    HTTPStatus.OK,
                    service.engine.get_support_diagnostics(
                        quarantine_summary={"count": len(items)},
                        timeline_limit=timeline_limit,
                        include_windows_diagnostics=False,
                        redact=True,
                    ),
                )
                return

            if path == "/api/v1/process-graph":
                qs = parse_qs(urlparse(self.path).query)
                raw_flag = (qs.get("include_exited", ["true"])[0] or "true").strip().lower()
                include_exited = raw_flag not in ("0", "false", "no")
                self._send_json(
                    HTTPStatus.OK,
                    service.engine.get_process_graph_snapshot(include_exited=include_exited),
                )
                return

            if path == "/api/v1/registry/snapshots":
                snapshots = service.engine.get_registry_rollback_snapshots()
                self._send_json(
                    HTTPStatus.OK,
                    {"count": len(snapshots), "snapshots": snapshots},
                )
                return

            if path == "/api/v1/registry/contracts":
                contracts = service.engine.get_registry_operation_contracts()
                self._send_json(
                    HTTPStatus.OK,
                    {"count": len(contracts), "contracts": contracts},
                )
                return

            if path == "/api/v1/filesystem/contracts":
                contracts = service.engine.get_filesystem_operation_contracts()
                self._send_json(
                    HTTPStatus.OK,
                    {"count": len(contracts), "contracts": contracts},
                )
                return

            if path == "/api/v1/wfp/status":
                self._send_json(HTTPStatus.OK, service.engine.get_wfp_status())
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            path = urlparse(self.path).path.rstrip("/") or "/"

            if path == "/api/v1/scans":
                body = self._read_json_body()
                if body is None:
                    return
                try:
                    raw_target = _validate_text_field(
                        body.get("target"), field="target", max_len=MAX_PATH_CHARS
                    )
                    use_cache = _validate_optional_bool(body, "use_cache", True)
                    scan_archives = _validate_optional_bool(body, "scan_archives", True)
                    yara_enabled = _validate_optional_bool(body, "yara_enabled", True)
                    max_workers = _validate_optional_int(
                        body, "max_workers", 4, min_val=1, max_val=MAX_SCAN_WORKERS
                    )
                    raw_profile = body.get("profile", "standard")
                    if not isinstance(raw_profile, str):
                        raise ValueError("Field 'profile' must be a string")
                    profile = ScanProfile(raw_profile.strip().lower())
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                target_path = Path(raw_target)
                if target_path.is_symlink():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": f"Refusing symlink scan target: {target_path}"}
                    )
                    return
                if not target_path.exists() or not (target_path.is_file() or target_path.is_dir()):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": f"Target not found: {target_path}"}
                    )
                    return

                try:
                    job = service.jobs.submit(
                        target=target_path,
                        profile=profile,
                        use_cache=use_cache,
                        scan_archives=scan_archives,
                        yara_enabled=yara_enabled,
                        max_workers=max_workers,
                    )
                    self._send_json(HTTPStatus.ACCEPTED, job.to_dict())
                except QueueFullError as exc:
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)})
                return

            if path.startswith("/api/v1/scans/") and path.endswith("/cancel"):
                if self._read_json_body() is None:
                    return
                scan_id = path[len("/api/v1/scans/") : -len("/cancel")].strip("/")
                if not _is_valid_resource_id(scan_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid scan_id format"})
                    return
                job = service.jobs.cancel(scan_id)
                if job is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Scan job not found"})
                    return
                self._send_json(HTTPStatus.OK, job.to_dict())
                return

            if path == "/api/v1/definitions/update":
                body = self._read_json_body()
                if body is None:
                    return
                try:
                    payload = service.apply_definition_update(body)
                    self._send_json(HTTPStatus.OK, payload)
                except SignatureVerificationError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                except (RollbackProtectionError, UpdateError, ValidationError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except TamperLockError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                return

            if path.startswith("/api/v1/quarantine/") and path.endswith("/restore"):
                entry_id = path[len("/api/v1/quarantine/") : -len("/restore")].strip("/")
                if not _is_valid_resource_id(entry_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid quarantine entry_id"})
                    return
                body = self._read_json_body()
                if body is None:
                    return
                try:
                    overwrite = _validate_optional_bool(body, "overwrite", False)
                    unverified = _validate_optional_bool(body, "unverified", False)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                try:
                    restored = service.restore_quarantine_entry(
                        entry_id,
                        overwrite=overwrite,
                        unverified=unverified,
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "entry_id": entry_id,
                            "restored_path": str(restored),
                            "verified": not unverified,
                        },
                    )
                except QuarantineError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                return

            if path.startswith("/api/v1/quarantine/") and path.endswith("/delete"):
                entry_id = path[len("/api/v1/quarantine/") : -len("/delete")].strip("/")
                if not _is_valid_resource_id(entry_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid quarantine entry_id"})
                    return
                body = self._read_json_body()
                if body is None:
                    return
                try:
                    confirmed = _validate_optional_bool(body, "confirmed", False)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if not confirmed:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Permanent deletion requires confirmed=true"},
                    )
                    return
                try:
                    deleted = service.delete_quarantine_entry(entry_id, confirmed=True)
                    if not deleted:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Quarantine entry not found"})
                        return
                    self._send_json(HTTPStatus.OK, {"entry_id": entry_id, "deleted": True})
                except QuarantineError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                except Exception:
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Quarantine delete failed"}
                    )
                return

            if path == "/api/v1/quarantine/cure":
                body = self._read_json_body()
                if body is None:
                    return
                rollback_entry_id = body.get("rollback_entry_id")
                if rollback_entry_id is not None:
                    try:
                        entry_id = _validate_text_field(
                            rollback_entry_id, field="rollback_entry_id", max_len=128
                        )
                        overwrite = _validate_optional_bool(body, "overwrite", True)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                    if not _is_valid_resource_id(entry_id):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST, {"error": "Invalid rollback_entry_id format"}
                        )
                        return
                    try:
                        restored = service.rollback_cure(entry_id, overwrite=overwrite)
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "success": True,
                                "rolled_back": True,
                                "entry_id": entry_id,
                                "restored_path": str(restored),
                            },
                        )
                    except QuarantineError as exc:
                        self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                    except Exception as exc:
                        self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                    return

                try:
                    raw_target = _validate_text_field(
                        body.get("target"), field="target", max_len=MAX_PATH_CHARS
                    )
                    target_member = body.get("target_member")
                    if target_member is not None:
                        target_member = _validate_text_field(
                            target_member, field="target_member", max_len=512
                        )
                    reason = body.get("reason", "Backup-first disinfection (REST API)")
                    reason_str = _validate_text_field(reason, field="reason", max_len=256)
                    rescan = _validate_optional_bool(body, "rescan", True)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                target_path = Path(raw_target)
                if target_path.is_symlink() or not target_path.exists() or not target_path.is_file():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Cure target must be an existing regular non-symlink file: {target_path}"},
                    )
                    return

                res = service.cure_file(
                    target_path,
                    reason=reason_str,
                    target_member=target_member,
                    rescan=rescan,
                )
                status_code = HTTPStatus.OK if res.success else HTTPStatus.UNPROCESSABLE_ENTITY
                self._send_json(status_code, res.to_dict())
                return

            if path == "/api/v1/usb/scan":
                body = self._read_json_body()
                if body is None:
                    return
                mount_path = body.get("mount_path")
                if mount_path is not None:
                    try:
                        mount_path = _validate_text_field(
                            mount_path, field="mount_path", max_len=MAX_PATH_CHARS
                        )
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                    mp = Path(mount_path)
                    if mp.is_symlink() or not mp.exists() or not mp.is_dir():
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": f"Invalid USB mount_path directory: {mount_path}"},
                        )
                        return
                events = service.scan_usb(mount_path)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "scanned": len(events),
                        "threats_found": sum(ev.get("threats_found", 0) for ev in events),
                        "events": events,
                    },
                )
                return

            if path == "/api/v1/security/tamper-lock":
                body = self._read_json_body()
                if body is None:
                    return
                raw_action = body.get("action", "status")
                if not isinstance(raw_action, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'action' must be a string"})
                    return
                action = raw_action.strip().lower()
                if action not in _ALLOWED_TAMPER_ACTIONS:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Unsupported tamper-lock action: {action!r}"},
                    )
                    return
                passphrase = body.get("passphrase")
                if passphrase is not None and not isinstance(passphrase, str):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST, {"error": "Field 'passphrase' must be a string"}
                    )
                    return
                passphrase_str = passphrase if isinstance(passphrase, str) else ""
                try:
                    if action == "enable":
                        service.engine.tamper_lock.enable(passphrase_str)
                    elif action == "disable":
                        service.engine.tamper_lock.disable(passphrase_str)
                    elif action == "verify":
                        ok = service.engine.tamper_lock.verify_passphrase(passphrase_str)
                        self._send_json(
                            HTTPStatus.OK if ok else HTTPStatus.FORBIDDEN,
                            {"verified": ok, **service.engine.tamper_lock.status()},
                        )
                        return
                    self._send_json(HTTPStatus.OK, service.engine.tamper_lock.status())
                except TamperLockError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/v1/scan/buffer":
                import base64

                body = self._read_json_body()
                if body is None:
                    return
                try:
                    filename = _validate_text_field(
                        body.get("filename", "amsi_buffer.bin"),
                        field="filename",
                        max_len=MAX_FILENAME_CHARS,
                    )
                    source = _validate_text_field(
                        body.get("source", "api"),
                        field="source",
                        max_len=64,
                    )
                    yara_enabled = _validate_optional_bool(body, "yara_enabled", True)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                raw_b64 = body.get("content_base64")
                raw_text = body.get("content")
                if raw_b64 is not None:
                    if not isinstance(raw_b64, str):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST, {"error": "Field 'content_base64' must be a string"}
                        )
                        return
                    try:
                        buf = base64.b64decode(raw_b64.encode("ascii"), validate=True)
                    except Exception:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid content_base64"})
                        return
                elif raw_text is not None:
                    if not isinstance(raw_text, str):
                        self._send_json(
                            HTTPStatus.BAD_REQUEST, {"error": "Field 'content' must be a string"}
                        )
                        return
                    buf = raw_text.encode("utf-8", errors="replace")
                else:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Provide 'content_base64' or 'content'"},
                    )
                    return

                if len(buf) > MAX_SCAN_BUFFER_BYTES:
                    self._send_json(
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                        {"error": f"Decoded buffer exceeds {MAX_SCAN_BUFFER_BYTES} bytes"},
                    )
                    return

                res = service.engine.scan_buffer(
                    buf,
                    filename=filename,
                    source=source,
                    yara_enabled=yara_enabled,
                )
                self._send_json(HTTPStatus.OK, res.to_dict())
                return

            if path == "/api/v1/scan/process":
                body = self._read_json_body()
                if body is None:
                    return
                if "pid" not in body:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'pid' is required"})
                    return
                try:
                    pid = _validate_optional_int(body, "pid", 0, min_val=1, max_val=0x7FFFFFFF)
                    max_regions = _validate_optional_int(body, "max_regions", 64, min_val=1, max_val=512)
                    max_bytes_per_region = _validate_optional_int(
                        body, "max_bytes_per_region", 4 * 1024 * 1024, min_val=4096, max_val=134217728
                    )
                    total_max_bytes = _validate_optional_int(
                        body, "total_max_bytes", 32 * 1024 * 1024, min_val=4096, max_val=134217728
                    )
                    include_readonly = _validate_optional_bool(body, "include_readonly", False)
                    yara_enabled = _validate_optional_bool(body, "yara_enabled", True)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                res = service.engine.scan_process_memory(
                    pid,
                    max_regions=max_regions,
                    max_bytes_per_region=max_bytes_per_region,
                    total_max_bytes=total_max_bytes,
                    include_readonly=include_readonly,
                    yara_enabled=yara_enabled,
                )
                self._send_json(HTTPStatus.OK, res.to_dict())
                return

            if path.startswith("/api/v1/registry/snapshots/") and path.endswith("/rollback"):
                snapshot_id = path[len("/api/v1/registry/snapshots/") : -len("/rollback")].strip("/")
                if not _is_valid_resource_id(snapshot_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid snapshot_id format"})
                    return
                if self._read_json_body() is None:
                    return
                result = service.engine.rollback_registry_snapshot(snapshot_id)
                if not result.get("restored"):
                    self._send_json(HTTPStatus.NOT_FOUND, result)
                    return
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/v1/wfp/rules":
                body = self._read_json_body()
                if body is None:
                    return
                try:
                    raw_match_type = _validate_text_field(
                        body.get("match_type"), field="match_type", max_len=16
                    ).lower()
                    if "value" not in body:
                        raise ValueError("Field 'value' is required")
                    raw_val = body["value"]
                    if not isinstance(raw_val, (str, int)) or isinstance(raw_val, bool):
                        raise ValueError("Field 'value' must be a string or integer")
                    enabled = _validate_optional_bool(body, "enabled", True)
                    rule_id: Optional[int] = None
                    if body.get("rule_id") is not None:
                        rule_id = _validate_optional_int(
                            body, "rule_id", 1, min_val=1, max_val=0xFFFFFFFF
                        )
                    label = ""
                    if body.get("label") is not None:
                        label = _validate_text_field(
                            body["label"], field="label", max_len=128
                        )
                    rule = service.engine.upsert_wfp_rule(
                        match_type=raw_match_type,
                        value=raw_val,
                        enabled=enabled,
                        rule_id=rule_id,
                        label=label,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"rule": rule, "status": service.engine.get_wfp_status()},
                )
                return

            if path.startswith("/api/v1/wfp/rules/") and path.endswith("/delete"):
                raw_rid = path[len("/api/v1/wfp/rules/") : -len("/delete")].strip("/")
                if not raw_rid.isdigit() or int(raw_rid) < 1:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid rule_id format"})
                    return
                if self._read_json_body() is None:
                    return
                rid = int(raw_rid)
                removed = service.engine.remove_wfp_rule(rid)
                if not removed:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "WFP rule not found"})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"removed": True, "rule_id": rid, "status": service.engine.get_wfp_status()},
                )
                return

            if path == "/api/v1/wfp/emergency-audit":
                if self._read_json_body() is None:
                    return
                status = service.engine.emergency_revert_wfp_audit()
                self._send_json(HTTPStatus.OK, status)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return SentinelRequestHandler


class SentinelLocalService:
    """
    Authenticated local HTTP REST daemon exposing Sentinel Core scanning,
    definition updates, detector telemetry, and quarantine management.
    """

    def __init__(
        self,
        *,
        engine: Optional[SentinelEngine] = None,
        vault_dir: Optional[Path] = None,
        host: str = "127.0.0.1",
        port: int = 8765,
        auth_token: Optional[str] = None,
        allow_remote: bool = False,
        max_queued_jobs: int = 8,
        clamd_port: Optional[int] = None,
    ) -> None:
        if host not in _LOOPBACK_HOSTS and not allow_remote:
            raise ValueError(
                f"Refusing non-loopback bind host {host!r}; local IPC must bind to 127.0.0.1 unless allow_remote=True."
            )
        if allow_remote and not auth_token:
            raise ValueError("Remote opt-in requires an explicit strong auth_token.")

        self.host = host
        self._requested_port = int(port)
        self.auth_token = auth_token or secrets.token_urlsafe(32)
        self.engine = engine or SentinelEngine.default()
        self._owns_engine = engine is None
        self.vault_dir = Path(vault_dir) if vault_dir else quarantine_dir()
        if getattr(self.engine.response_coordinator, "remediation", None) is None:
            try:
                self.engine.bind_remediation_coordinator(
                    vault_dir=self.vault_dir,
                    auto_quarantine_malicious=False,
                    enforce_mode=False,
                )
            except Exception:
                logger.debug("RemediationCoordinator binding deferred", exc_info=True)
        self.jobs = ScanJobManager(self.engine, max_queued=max_queued_jobs)
        self.usb_monitor = USBMassStorageDaemon(
            self.engine,
            policy=USBScanPolicy(
                auto_scan_on_connect=True,
                scan_profile=ScanProfile.QUICK,
                poll_interval_seconds=2.0,
            ),
        )
        self._clamd_port = int(clamd_port) if clamd_port is not None else None
        self._clamd: Optional[Any] = None
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    @property
    def clamd_bound_port(self) -> Optional[int]:
        if self._clamd is not None:
            return int(self._clamd.bound_port)
        return self._clamd_port

    def start(self) -> None:
        if self._httpd is not None:
            return
        handler_cls = _make_handler_class(self)
        self._httpd = ThreadingHTTPServer((self.host, self._requested_port), handler_cls)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="sentinel-local-api",
            daemon=True,
        )
        self._thread.start()
        if self._clamd_port is not None and self._clamd is None:
            from sentinel.service.clamd_compat import ClamdCompatServer

            self._clamd = ClamdCompatServer(
                self.engine,
                host="127.0.0.1",
                port=self._clamd_port,
            )
            self._clamd.start()
        try:
            self.usb_monitor.start()
        except Exception:
            logger.debug("USB monitor failed to start", exc_info=True)
        if sys.platform == "win32":
            try:
                self.engine.start_realtime_protection()
            except Exception:
                pass  # Native service/minifilter absent is non-fatal; user-mode bridges remain active.

    def stop(self) -> None:
        if self._clamd is not None:
            try:
                self._clamd.stop()
            finally:
                self._clamd = None
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            finally:
                self._httpd = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
            self._thread = None
        self.usb_monitor.stop()
        self.jobs.shutdown()
        if self._owns_engine:
            self.engine.shutdown()

    def __enter__(self) -> SentinelLocalService:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()

    def scan_usb(self, mount_path: Optional[str] = None) -> list[dict[str, Any]]:
        if mount_path:
            mp = Path(mount_path)
            dev = USBDeviceInfo(device_id=f"manual:{mp}", mount_path=mp, label=mp.name)
            return [self.usb_monitor.scan_device(dev).to_dict()]
        devices = self.usb_monitor.list_devices()
        return [self.usb_monitor.scan_device(d).to_dict() for d in devices]

    def get_status_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "engine_version": ENGINE_VERSION,
            "protection_health": self.engine.get_protection_health().to_dict(),
            "unified_status": self.engine.get_unified_protection_status().to_dict(),
            "definitions": self.engine.get_definition_health(),
            "update_history": self.engine.get_update_history(limit=10),
            "detectors": [d.to_dict() for d in self.engine.get_detector_health()],
            "cache": self.engine.get_cache_stats(),
            "queue_depth": self.jobs.queue_depth(),
            "usb": self.usb_monitor.status(),
            "clamd": {
                "enabled": self._clamd is not None,
                "port": self.clamd_bound_port,
            },
        }
        if getattr(self.engine, "realtime_protection_active", False):
            try:
                payload["defender_parity"] = self.engine.get_defender_parity_status()
            except Exception as exc:
                payload["defender_parity"] = {"error": str(exc)}
        return payload

    def list_quarantine(self) -> list[dict[str, Any]]:
        svc = RecoverableQuarantineService(self.vault_dir)
        return [
            {
                "entry_id": e.entry_id,
                "filename": e.filename,
                "original_path": e.original_path,
                "sha256": e.sha256,
                "size_bytes": e.size_bytes,
                "verdict": e.verdict,
                "reason": e.reason,
                "state": e.state.value,
                "created_at": e.created_at,
                "encrypted": e.encrypted,
            }
            for e in svc.list_entries(active_only=True)
        ]

    def restore_quarantine_entry(
        self, entry_id: str, *, overwrite: bool = False, unverified: bool = False
    ) -> Path:
        svc = RecoverableQuarantineService(self.vault_dir)
        if unverified:
            return svc.restore_unverified(
                entry_id, allow_unverified=True, overwrite=overwrite
            )
        return svc.restore(entry_id, overwrite=overwrite)

    def delete_quarantine_entry(self, entry_id: str, *, confirmed: bool = False) -> bool:
        svc = RecoverableQuarantineService(self.vault_dir)
        return svc.delete(entry_id, confirmed=confirmed)

    def cure_file(
        self,
        path: Path | str,
        *,
        reason: str = "Backup-first disinfection (REST API)",
        target_member: Optional[str] = None,
        rescan: bool = True,
    ) -> Any:
        return self.engine.cure_file(
            Path(path),
            reason=reason,
            target_member=target_member,
            vault_dir=self.vault_dir,
            rescan=rescan,
        )

    def rollback_cure(self, entry_id: str, *, overwrite: bool = True) -> Path:
        return self.engine.rollback_cure(
            entry_id,
            overwrite=overwrite,
            vault_dir=self.vault_dir,
        )

    def apply_definition_update(self, body: dict[str, Any]) -> dict[str, Any]:
        pubkey: Optional[Ed25519PublicKey] = None
        pubkey_pem = body.get("pubkey_pem")
        pubkey_file = body.get("pubkey_file")
        if pubkey_pem is not None:
            pem_text = _validate_text_field(
                pubkey_pem, field="pubkey_pem", max_len=16384, allow_empty=True
            )
            if pem_text.strip():
                loaded = load_pem_public_key(pem_text.encode("utf-8"))
                if not isinstance(loaded, Ed25519PublicKey):
                    raise ValueError("pubkey_pem is not an Ed25519 public key")
                pubkey = loaded
        if pubkey is None and pubkey_file is not None:
            key_path_str = _validate_text_field(
                pubkey_file, field="pubkey_file", max_len=MAX_PATH_CHARS, allow_empty=True
            )
            if key_path_str.strip():
                key_path = Path(key_path_str)
                if key_path.is_symlink() or not key_path.exists() or not key_path.is_file():
                    raise ValidationError("pubkey_file must be an existing regular non-symlink file")
                if key_path.stat().st_size > MAX_KEY_FILE_BYTES:
                    raise ValidationError("pubkey_file exceeds maximum key size")
                loaded = load_pem_public_key(key_path.read_bytes())
                if not isinstance(loaded, Ed25519PublicKey):
                    raise ValueError("pubkey_file is not an Ed25519 public key")
                pubkey = loaded

        allow_rollback = _validate_optional_bool(body, "allow_rollback", False)
        if allow_rollback:
            passphrase = body.get("tamper_passphrase")
            if passphrase is not None and not isinstance(passphrase, str):
                raise ValueError("Field 'tamper_passphrase' must be a string")
            self.engine.tamper_lock.require_authorized(
                passphrase if isinstance(passphrase, str) else None,
                action="allow definition rollback",
            )
        verify_only = _validate_optional_bool(body, "verify_only", False)
        file_arg = body.get("file")
        url_arg = body.get("url")
        if file_arg is not None:
            file_arg = _validate_text_field(file_arg, field="file", max_len=MAX_PATH_CHARS)
        if url_arg is not None:
            url_arg = _validate_text_field(url_arg, field="url", max_len=MAX_PATH_CHARS)

        if verify_only:
            if not file_arg:
                raise ValueError("verify_only requires a 'file' manifest path")
            return self.engine.verify_update_manifest(
                Path(file_arg),
                public_key=pubkey,
                allow_rollback=allow_rollback,
            )
        if file_arg:
            res = self.engine.update_definitions_from_file(
                Path(file_arg),
                public_key=pubkey,
                allow_rollback=allow_rollback,
            )
        elif url_arg:
            res = self.engine.update_definitions_from_url(
                url_arg,
                public_key=pubkey,
                allow_rollback=allow_rollback,
            )
        else:
            force = _validate_optional_bool(body, "force", False)
            synced = self.engine.sync_baseline_definitions(force=force)
            return {
                "updated": synced,
                "version": self.engine.definition_store.version,
            }

        return {
            "success": res.success,
            "previous_version": res.previous_version,
            "version": res.active_version,
            "entries_applied": res.entries_applied,
            "yara_rules_applied": res.yara_rules_applied,
            "revocations_applied": res.revocations_applied,
            "source": res.source,
            "message": res.message,
        }
