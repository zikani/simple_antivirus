"""Authenticated local REST daemon server exposing Sentinel Core v1 API endpoints."""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import ScanProfile
from sentinel.engine.response.quarantine import (
    QuarantineError,
    RecoverableQuarantineService,
)
from sentinel.service.job_manager import QueueFullError, ScanJobManager
from sentinel.utils.paths import quarantine_dir

logger = logging.getLogger("sentinel.service.http")

MAX_REQUEST_BODY_BYTES = 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _make_handler_class(service: SentinelLocalService) -> type[BaseHTTPRequestHandler]:
    class SentinelRequestHandler(BaseHTTPRequestHandler):
        server_version = f"SentinelCore/{ENGINE_VERSION}"

        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("HTTP %s - " + format, self.address_string(), *args)

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            auth_header = self.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth_header.startswith(prefix):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return False
            token = auth_header[len(prefix) :].strip()
            if not hmac.compare_digest(token, service.auth_token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return False
            return True

        def _read_json_body(self) -> Optional[dict[str, Any]]:
            raw_len = self.headers.get("Content-Length", "0").strip()
            try:
                content_len = int(raw_len)
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return None
            if content_len < 0 or content_len > MAX_REQUEST_BODY_BYTES:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"error": f"Request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"},
                )
                return None
            if content_len == 0:
                return {}
            raw_bytes = self.rfile.read(content_len)
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return None
            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
                return None
            return parsed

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

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            path = urlparse(self.path).path.rstrip("/") or "/"

            if path == "/api/v1/scans":
                body = self._read_json_body()
                if body is None:
                    return
                raw_target = body.get("target")
                if not isinstance(raw_target, str) or not raw_target.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'target' path"})
                    return
                target_path = Path(raw_target)
                if not target_path.exists():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Target not found: {target_path}"})
                    return
                raw_profile = str(body.get("profile", "standard")).lower()
                try:
                    profile = ScanProfile(raw_profile)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid profile: {raw_profile}"})
                    return
                try:
                    job = service.jobs.submit(
                        target=target_path,
                        profile=profile,
                        use_cache=bool(body.get("use_cache", True)),
                        scan_archives=bool(body.get("scan_archives", True)),
                        yara_enabled=bool(body.get("yara_enabled", True)),
                        max_workers=int(body.get("max_workers", 4)),
                    )
                    self._send_json(HTTPStatus.ACCEPTED, job.to_dict())
                except QueueFullError as exc:
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)})
                return

            if path.startswith("/api/v1/scans/") and path.endswith("/cancel"):
                if self._read_json_body() is None:
                    return
                scan_id = path[len("/api/v1/scans/") : -len("/cancel")].strip("/")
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
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                return

            if path.startswith("/api/v1/quarantine/") and path.endswith("/restore"):
                entry_id = path[len("/api/v1/quarantine/") : -len("/restore")].strip("/")
                body = self._read_json_body()
                if body is None:
                    return
                try:
                    restored = service.restore_quarantine_entry(
                        entry_id,
                        overwrite=bool(body.get("overwrite", False)),
                        unverified=bool(body.get("unverified", False)),
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "entry_id": entry_id,
                            "restored_path": str(restored),
                            "verified": not bool(body.get("unverified", False)),
                        },
                    )
                except QuarantineError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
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
        self.jobs = ScanJobManager(self.engine, max_queued=max_queued_jobs)
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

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

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            finally:
                self._httpd = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
            self._thread = None
        self.jobs.shutdown()
        if self._owns_engine:
            self.engine.shutdown()

    def __enter__(self) -> SentinelLocalService:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()

    def get_status_payload(self) -> dict[str, Any]:
        return {
            "engine_version": ENGINE_VERSION,
            "protection_health": self.engine.get_protection_health().to_dict(),
            "definitions": self.engine.get_definition_health(),
            "update_history": self.engine.get_update_history(limit=10),
            "detectors": [d.to_dict() for d in self.engine.get_detector_health()],
            "cache": self.engine.get_cache_stats(),
            "queue_depth": self.jobs.queue_depth(),
        }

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

    def apply_definition_update(self, body: dict[str, Any]) -> dict[str, Any]:
        pubkey: Optional[Ed25519PublicKey] = None
        pubkey_pem = body.get("pubkey_pem")
        pubkey_file = body.get("pubkey_file")
        if isinstance(pubkey_pem, str) and pubkey_pem.strip():
            loaded = load_pem_public_key(pubkey_pem.encode("utf-8"))
            if not isinstance(loaded, Ed25519PublicKey):
                raise ValueError("pubkey_pem is not an Ed25519 public key")
            pubkey = loaded
        elif isinstance(pubkey_file, str) and pubkey_file.strip():
            loaded = load_pem_public_key(Path(pubkey_file).read_bytes())
            if not isinstance(loaded, Ed25519PublicKey):
                raise ValueError("pubkey_file is not an Ed25519 public key")
            pubkey = loaded

        allow_rollback = bool(body.get("allow_rollback", False))
        verify_only = bool(body.get("verify_only", False))
        if verify_only:
            if not (isinstance(body.get("file"), str) and body["file"].strip()):
                raise ValueError("verify_only requires a 'file' manifest path")
            return self.engine.verify_update_manifest(
                Path(body["file"]),
                public_key=pubkey,
                allow_rollback=allow_rollback,
            )
        if isinstance(body.get("file"), str) and body["file"].strip():
            res = self.engine.update_definitions_from_file(
                Path(body["file"]),
                public_key=pubkey,
                allow_rollback=allow_rollback,
            )
        elif isinstance(body.get("url"), str) and body["url"].strip():
            res = self.engine.update_definitions_from_url(
                body["url"],
                public_key=pubkey,
                allow_rollback=allow_rollback,
            )
        else:
            synced = self.engine.sync_baseline_definitions(force=bool(body.get("force", False)))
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
