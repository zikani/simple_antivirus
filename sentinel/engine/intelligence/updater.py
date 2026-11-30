"""Atomic, rollback-protected threat definition updater."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from sentinel.engine.errors import (
    RollbackProtectionError,
    SignatureVerificationError,
    UpdateError,
    ValidationError,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.validator import parse_version

MAX_MANIFEST_BYTES = 10 * 1024 * 1024  # 10 MiB hard download cap
MAX_REDIRECT_HOPS = 3
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".arpa", ".lan", ".home")


def _assert_public_ip(ip_str: str, raw_host: str) -> None:
    ip = ipaddress.ip_address(ip_str)
    mapped = getattr(ip, "ipv4_mapped", None)
    for candidate in (ip, mapped) if mapped is not None else (ip,):
        if (
            candidate.is_loopback
            or candidate.is_private
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
            or not candidate.is_global
        ):
            raise UpdateError(
                f"Blocked non-public destination IP ({candidate}) resolved for host {raw_host!r}"
            )


def _default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for _fam, _type, _proto, _canon, sockaddr in infos:
        if sockaddr and sockaddr[0]:
            ips.append(str(sockaddr[0]).split("%", 1)[0])
    return ips


def load_ed25519_public_key(pem_path: Path) -> Ed25519PublicKey:
    """Load and validate an Ed25519 PEM public key from disk."""
    try:
        pem_bytes = Path(pem_path).read_bytes()
        key = load_pem_public_key(pem_bytes)
    except Exception as exc:
        raise ValidationError(f"Invalid Ed25519 public key file {pem_path}: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValidationError(f"Public key {pem_path} is not an Ed25519 key.")
    return key


@dataclass(frozen=True)
class UpdateResult:
    success: bool
    previous_version: str
    active_version: str
    entries_applied: int
    yara_rules_applied: int
    source: str
    message: str


class DefinitionUpdater:
    """Handles signed manifest verification, anti-rollback checks, atomic staging, and LKG recovery."""

    def __init__(
        self,
        store: DefinitionStore,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        hmac_secret: Optional[bytes] = None,
        backup_dir: Optional[Path] = None,
        dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
    ) -> None:
        self.store = store
        self.public_key = public_key
        self.hmac_secret = hmac_secret
        self.backup_dir = backup_dir or (store.db_path.parent / "definitions_lkg")
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.lkg_path = self.backup_dir / "definitions.lkg.db"
        self._dns_resolver = dns_resolver or _default_dns_resolver

    def _snapshot_database(self, source: Path, destination: Path) -> None:
        """Create a consistent SQLite snapshot and close both handles before returning."""
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            destination.unlink()
        # sqlite3.Connection's context manager commits/rolls back; it does NOT close.
        # Explicit closing is required on Windows before replacing or renaming files.
        with closing(sqlite3.connect(str(source), timeout=30.0)) as src:
            with closing(sqlite3.connect(str(destination), timeout=30.0)) as dst:
                src.backup(dst)
                dst.commit()

    def validate_remote_url(self, url: str, *, strict_dns: bool = False) -> str:
        raw = str(url or "").strip()
        if not raw:
            raise UpdateError("Definition update URL cannot be empty.")
        parsed = urlparse(raw)
        if parsed.scheme.lower() != "https":
            raise UpdateError(f"Definition updates require HTTPS transport (got {parsed.scheme!r}).")
        if parsed.username or parsed.password:
            raise UpdateError("Definition update URL must not contain embedded credentials.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise UpdateError(f"Invalid port in definition update URL: {exc}") from exc
        if port not in (None, 443):
            raise UpdateError(f"Definition updates require standard HTTPS port 443 (got {port}).")

        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise UpdateError("Definition update URL must include a valid hostname.")
        if host in _BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in _BLOCKED_HOST_SUFFIXES):
            raise UpdateError(f"Blocked internal or loopback update host: {host!r}")

        try:
            _assert_public_ip(host, host)
            return raw
        except ValueError:
            # Domain hostname rather than IP literal: resolve and verify every returned IP
            pass

        try:
            resolved_ips = self._dns_resolver(host, port or 443)
        except OSError as exc:
            if strict_dns:
                raise UpdateError(f"DNS resolution failed for update host {host!r}: {exc}") from exc
            resolved_ips = []

        if strict_dns and not resolved_ips:
            raise UpdateError(f"DNS resolution returned no addresses for update host {host!r}.")

        for ip_str in resolved_ips:
            try:
                _assert_public_ip(ip_str, host)
            except ValueError as exc:
                raise UpdateError(
                    f"DNS resolution returned invalid IP address {ip_str!r} for {host!r}"
                ) from exc

        return raw

    def fetch_manifest(
        self,
        url: str,
        *,
        timeout: float = 15.0,
        max_bytes: int = MAX_MANIFEST_BYTES,
        session: Optional[Any] = None,
        strict_dns: Optional[bool] = None,
    ) -> DefinitionManifest:
        """Download and schema-parse a manifest over validated HTTPS without unsafe redirects or SSRF."""
        enforce_dns = (session is None) if strict_dns is None else bool(strict_dns)
        current_url = self.validate_remote_url(url, strict_dns=enforce_dns)
        client = session or requests
        headers = {
            "Accept": "application/json",
            "User-Agent": "Sentinel-Updater/1.1",
        }

        response = None
        for _hop in range(MAX_REDIRECT_HOPS + 1):
            try:
                # Re-validate destination & DNS before each outbound hop to mitigate rebinding
                current_url = self.validate_remote_url(current_url, strict_dns=enforce_dns)
                response = client.get(
                    current_url,
                    headers=headers,
                    timeout=float(timeout),
                    allow_redirects=False,
                    verify=True,
                    stream=True,
                )
            except UpdateError:
                raise
            except Exception as exc:
                raise UpdateError(f"Failed fetching definition manifest: {exc}") from exc

            status = int(getattr(response, "status_code", 0))
            if status in (301, 302, 303, 307, 308):
                location = (getattr(response, "headers", {}) or {}).get("Location", "")
                if hasattr(response, "close"):
                    response.close()
                if not location:
                    raise UpdateError("Definition server returned redirect without Location header.")
                current_url = self.validate_remote_url(
                    urljoin(current_url, str(location)), strict_dns=enforce_dns
                )
                continue
            break
        else:
            raise UpdateError("Exceeded maximum HTTPS redirect hops fetching definition manifest.")

        try:
            if response is None:
                raise UpdateError("No HTTP response received from definition server.")
            status = int(getattr(response, "status_code", 0))
            if status < 200 or status >= 300:
                raise UpdateError(f"Definition server returned HTTP {status}.")

            chunks: list[bytes] = []
            total_read = 0
            if hasattr(response, "iter_content"):
                for chunk in response.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total_read += len(chunk)
                    if total_read > max_bytes:
                        raise UpdateError(
                            f"Definition manifest exceeds maximum allowed size ({max_bytes} bytes)."
                        )
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)
            else:
                raw_bytes = bytes(getattr(response, "content", b""))
                if len(raw_bytes) > max_bytes:
                    raise UpdateError(
                        f"Definition manifest exceeds maximum allowed size ({max_bytes} bytes)."
                    )
        finally:
            if response is not None and hasattr(response, "close"):
                response.close()

        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValidationError(f"Downloaded definition manifest is not valid UTF-8 JSON: {exc}") from exc
        return DefinitionManifest.from_dict(payload)

    def fetch_and_apply(
        self,
        url: str,
        *,
        allow_rollback: bool = False,
        timeout: float = 15.0,
        session: Optional[Any] = None,
        now: Optional[datetime] = None,
    ) -> UpdateResult:
        """Fetch an HTTPS manifest, verify signature/schema, and atomically apply it."""
        safe_url = self.validate_remote_url(url)
        manifest = self.fetch_manifest(safe_url, timeout=timeout, session=session)
        return self.apply_manifest(
            manifest,
            source=safe_url,
            allow_rollback=allow_rollback,
            now=now,
        )

    def apply_manifest(
        self,
        manifest: DefinitionManifest,
        *,
        source: str = "local-manifest",
        allow_rollback: bool = False,
        now: Optional[datetime] = None,
    ) -> UpdateResult:
        previous_version = self.store.version

        # 1. Verify cryptographic signature FIRST
        try:
            manifest.verify_signature(
                public_key=self.public_key, hmac_secret=self.hmac_secret
            )
            manifest.validate_schema(now=now)
        except (SignatureVerificationError, ValidationError) as exc:
            self.store.record_update_event(
                previous_version, manifest.version, "rejected", source, str(exc)
            )
            raise

        # 2. Enforce anti-rollback protection
        current_tuple = parse_version(previous_version)
        target_tuple = parse_version(manifest.version)
        if target_tuple < current_tuple and not allow_rollback:
            msg = (
                f"Rollback rejected: manifest version {manifest.version} is older "
                f"than active version {previous_version}."
            )
            self.store.record_update_event(
                previous_version, manifest.version, "rejected_rollback", source, msg
            )
            raise RollbackProtectionError(msg)

        # 3. Backup last-known-good store before staging
        if self.store.db_path.exists():
            fd, tmp_name = tempfile.mkstemp(
                prefix="definitions-lkg-", suffix=".tmp", dir=str(self.backup_dir)
            )
            os.close(fd)
            tmp_lkg = Path(tmp_name)
            try:
                self._snapshot_database(self.store.db_path, tmp_lkg)
                os.replace(tmp_lkg, self.lkg_path)
            finally:
                if tmp_lkg.exists():
                    tmp_lkg.unlink()

        # 4. Stage into a temporary DB, validate, then atomically swap into place
        fd, staged_name = tempfile.mkstemp(
            prefix="sentinel_stage_", suffix=".db", dir=str(self.store.db_path.parent)
        )
        os.close(fd)
        staged_path = Path(staged_name)
        try:
            if self.store.db_path.exists():
                self._snapshot_database(self.store.db_path, staged_path)
            staged_store = DefinitionStore(staged_path)
            for entry in manifest.entries:
                staged_store.add_sha256_definition(entry)
            for rule in manifest.yara_rules:
                staged_store.add_yara_rule(
                    str(rule["rule_name"]),
                    str(rule["rule_content"]),
                    source=str(rule.get("source", manifest.key_id)),
                    rationale=str(rule.get("rationale", "")),
                    version=manifest.version,
                    review_status=str(rule.get("review_status", "verified")),
                    severity=str(rule.get("severity", "suspicious")),
                    enabled=bool(rule.get("enabled", True)),
                )
            staged_store.set_version(manifest.version)
            staged_store.record_update_event(
                previous_version,
                manifest.version,
                "applied",
                source,
                f"Applied {len(manifest.entries)} hashes and {len(manifest.yara_rules)} rules",
            )
            os.replace(staged_path, self.store.db_path)
            # The store may have cached its pre-update version and lookup index.
            self.store.clear_caches()
        except Exception as exc:
            if staged_path.exists():
                try:
                    staged_path.unlink()
                except OSError:
                    pass
            self.store.record_update_event(
                previous_version, manifest.version, "failed", source, str(exc)
            )
            if isinstance(exc, UpdateError):
                raise
            raise UpdateError(f"Failed staging definition update: {exc}") from exc

        return UpdateResult(
            success=True,
            previous_version=previous_version,
            active_version=self.store.version,
            entries_applied=len(manifest.entries),
            yara_rules_applied=len(manifest.yara_rules),
            source=source,
            message=f"Definitions updated to {self.store.version}",
        )

    def apply_manifest_file(
        self,
        manifest_path: Path,
        *,
        allow_rollback: bool = False,
        now: Optional[datetime] = None,
    ) -> UpdateResult:
        try:
            data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValidationError(f"Could not parse manifest JSON: {exc}") from exc
        manifest = DefinitionManifest.from_dict(data)
        return self.apply_manifest(
            manifest,
            source=str(manifest_path),
            allow_rollback=allow_rollback,
            now=now,
        )

    def has_last_known_good(self) -> bool:
        return self.lkg_path.exists()

    def restore_last_known_good(self) -> bool:
        """Restore the last-known-good snapshot if active store is corrupted or broken."""
        if not self.lkg_path.exists():
            return False
        previous_version = self.store.version if self.store.db_path.exists() else "unknown"
        tmp_restore = self.store.db_path.with_suffix(".restore")
        self._snapshot_database(self.lkg_path, tmp_restore)
        os.replace(tmp_restore, self.store.db_path)
        self.store.clear_caches()
        restored_version = self.store.version
        self.store.record_update_event(
            previous_version,
            restored_version,
            "restored_lkg",
            str(self.lkg_path),
            f"Restored last-known-good snapshot ({previous_version} -> {restored_version})",
        )
        return True

