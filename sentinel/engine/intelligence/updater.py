"""Atomic, rollback-protected threat definition updater."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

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
from sentinel.engine.intelligence.transport import (
    DEFAULT_MAX_MANIFEST_BYTES,
    DEFAULT_MAX_REDIRECT_HOPS,
    HardenedUpdateTransport,
    assert_public_ip,
    default_dns_resolver,
)
from sentinel.engine.intelligence.validator import parse_version

MAX_MANIFEST_BYTES = DEFAULT_MAX_MANIFEST_BYTES
MAX_REDIRECT_HOPS = DEFAULT_MAX_REDIRECT_HOPS


def _assert_public_ip(ip_str: str, raw_host: str) -> None:
    assert_public_ip(ip_str, raw_host)


def _default_dns_resolver(host: str, port: int) -> list[str]:
    return default_dns_resolver(host, port)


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
    revocations_applied: int = 0
    hashes_added: int = 0
    rules_added: int = 0


class DefinitionUpdater:
    """Handles signed manifest verification, anti-rollback checks, atomic staging, and LKG recovery."""

    def __init__(
        self,
        store: DefinitionStore,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        trusted_keys: Optional[dict[str, Ed25519PublicKey]] = None,
        revoked_key_ids: Optional[set[str]] = None,
        hmac_secret: Optional[bytes] = None,
        backup_dir: Optional[Path] = None,
        dns_resolver: Optional[Callable[[str, int], list[str]]] = None,
        transport: Optional[HardenedUpdateTransport] = None,
    ) -> None:
        self.store = store
        self.public_key = public_key
        self._trusted_keys: dict[str, Ed25519PublicKey] = dict(trusted_keys or {})
        self._revoked_key_ids: set[str] = {str(k).strip() for k in (revoked_key_ids or set()) if str(k).strip()}
        self.hmac_secret = hmac_secret
        self.backup_dir = backup_dir or (store.db_path.parent / "definitions_lkg")
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.lkg_path = self.backup_dir / "definitions.lkg.db"
        self._dns_resolver = dns_resolver or _default_dns_resolver
        self._transport = transport or HardenedUpdateTransport(
            dns_resolver=self._dns_resolver,
            max_redirects=MAX_REDIRECT_HOPS,
        )
        self.reconcile_interrupted_updates()

    def _verify_sqlite_integrity(self, db_path: Path) -> None:
        try:
            with closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
                row = conn.execute("PRAGMA quick_check").fetchone()
            if not row or str(row[0]).lower() != "ok":
                raise UpdateError(f"SQLite integrity check failed for {db_path.name}: {row}")
        except UpdateError:
            raise
        except Exception as exc:
            raise UpdateError(f"SQLite integrity verification error for {db_path.name}: {exc}") from exc

    def reconcile_interrupted_updates(self) -> int:
        """Remove leftover temp files from interrupted staging/LKG operations without touching active DBs."""
        removed = 0
        patterns = (
            (self.store.db_path.parent, "sentinel_stage_*.db*"),
            (self.store.db_path.parent, f"{self.store.db_path.stem}.restore*"),
            (self.backup_dir, "definitions-lkg-*.tmp*"),
        )
        for directory, pattern in patterns:
            if not directory.exists():
                continue
            for candidate in directory.glob(pattern):
                if candidate == self.store.db_path or candidate == self.lkg_path:
                    continue
                if candidate.is_file() and not candidate.is_symlink():
                    try:
                        candidate.unlink()
                        removed += 1
                    except OSError:
                        pass
        return removed

    def _resolve_verification_key(self, key_id: str) -> Optional[Ed25519PublicKey]:
        if self._trusted_keys:
            if key_id in self._trusted_keys:
                return self._trusted_keys[key_id]
            raise SignatureVerificationError(f"Manifest signing key_id {key_id!r} is not in trusted keyring.")
        return self.public_key

    def _snapshot_database(self, source: Path, destination: Path) -> None:
        """Create a consistent SQLite snapshot and close both handles before returning."""
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            try:
                if destination.stat().st_size > 0:
                    destination.unlink()
            except PermissionError:
                pass
        with closing(sqlite3.connect(str(source), timeout=30.0)) as src:
            with closing(sqlite3.connect(str(destination), timeout=30.0)) as dst:
                src.backup(dst)
                dst.commit()

    def _replace_database(self, source: Path, destination: Path) -> None:
        """
        Atomically replace a SQLite database file, tolerating transient Windows locks
        and falling back to SQLite online backup when concurrent readers hold handles.
        """
        destination.parent.mkdir(parents=True, exist_ok=True)
        last_exc: Optional[OSError] = None
        for attempt in range(10):
            try:
                os.replace(source, destination)
                return
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.02 * (attempt + 1))

        try:
            with closing(sqlite3.connect(str(source), timeout=30.0)) as src:
                with closing(sqlite3.connect(str(destination), timeout=30.0)) as dst:
                    src.backup(dst)
                    dst.commit()
        except Exception as backup_exc:
            raise last_exc or backup_exc

        try:
            source.unlink()
        except OSError:
            pass

    def validate_remote_url(self, url: str, *, strict_dns: bool = False) -> str:
        return self._transport.validate_and_resolve(url, strict_dns=strict_dns).url

    def fetch_manifest(
        self,
        url: str,
        *,
        timeout: float = 15.0,
        max_bytes: int = MAX_MANIFEST_BYTES,
        session: Optional[Any] = None,
        strict_dns: Optional[bool] = None,
    ) -> DefinitionManifest:
        """Download and schema-parse a manifest over connection-bound validated HTTPS."""
        resp = self._transport.fetch(
            url,
            timeout=timeout,
            max_bytes=max_bytes,
            session=session,
            strict_dns=strict_dns,
        )
        try:
            payload = json.loads(resp.body.decode("utf-8"))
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

    def verify_manifest(
        self,
        manifest: DefinitionManifest,
        *,
        allow_rollback: bool = False,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        """
        Perform non-mutating pre-flight cryptographic, schema, key-revocation, and
        anti-rollback verification on a DefinitionManifest without modifying active DB.
        """
        previous_version = self.store.version
        if manifest.key_id in self._revoked_key_ids or self.store.is_key_revoked(manifest.key_id):
            raise SignatureVerificationError(
                f"Signing key {manifest.key_id!r} has been emergency-revoked."
            )

        verify_pub = (
            self._resolve_verification_key(manifest.key_id)
            if manifest.algorithm == "ed25519"
            else self.public_key
        )
        manifest.verify_signature(public_key=verify_pub, hmac_secret=self.hmac_secret)
        manifest.validate_schema(now=now)

        if manifest.key_id in manifest.revoked_keys:
            raise SignatureVerificationError(
                f"Manifest signed by key {manifest.key_id!r} attempts self-revocation without alternate active key."
            )

        current_tuple = parse_version(previous_version)
        target_tuple = parse_version(manifest.version)
        rollback_detected = target_tuple < current_tuple
        if rollback_detected and not allow_rollback:
            raise RollbackProtectionError(
                f"Rollback rejected: manifest version {manifest.version} is older "
                f"than active version {previous_version}."
            )

        return {
            "valid": True,
            "previous_version": previous_version,
            "target_version": manifest.version,
            "key_id": manifest.key_id,
            "algorithm": manifest.algorithm,
            "created_at": manifest.created_at,
            "expires_at": manifest.expires_at,
            "payload_sha256": manifest.payload_sha256,
            "entries_count": len(manifest.entries),
            "yara_rules_count": len(manifest.yara_rules),
            "revoked_entries_count": len(manifest.revoked_entries),
            "revoked_rules_count": len(manifest.revoked_rules),
            "revoked_keys_count": len(manifest.revoked_keys),
            "rollback_detected": rollback_detected,
        }

    def verify_manifest_file(
        self,
        manifest_path: Path,
        *,
        allow_rollback: bool = False,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        """Parse and run non-mutating verification checks against a local manifest JSON file."""
        try:
            data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValidationError(f"Could not parse manifest JSON: {exc}") from exc
        manifest = DefinitionManifest.from_dict(data)
        summary = self.verify_manifest(manifest, allow_rollback=allow_rollback, now=now)
        summary["source"] = str(manifest_path)
        return summary

    def apply_manifest(
        self,
        manifest: DefinitionManifest,
        *,
        source: str = "local-manifest",
        allow_rollback: bool = False,
        now: Optional[datetime] = None,
    ) -> UpdateResult:
        previous_version = self.store.version

        # 0. Emergency key revocation check BEFORE verification
        if manifest.key_id in self._revoked_key_ids or self.store.is_key_revoked(manifest.key_id):
            msg = f"Signing key {manifest.key_id!r} has been emergency-revoked."
            self.store.record_update_event(
                previous_version, manifest.version, "rejected_revoked_key", source, msg
            )
            raise SignatureVerificationError(msg)

        # 1. Verify cryptographic signature FIRST
        try:
            verify_pub = (
                self._resolve_verification_key(manifest.key_id)
                if manifest.algorithm == "ed25519"
                else self.public_key
            )
            manifest.verify_signature(
                public_key=verify_pub, hmac_secret=self.hmac_secret
            )
            manifest.validate_schema(now=now)
        except (SignatureVerificationError, ValidationError) as exc:
            self.store.record_update_event(
                previous_version, manifest.version, "rejected", source, str(exc)
            )
            raise

        # Reject manifests signed with a key they themselves revoke
        if manifest.key_id in manifest.revoked_keys:
            msg = f"Manifest signed by key {manifest.key_id!r} attempts self-revocation without alternate active key."
            self.store.record_update_event(
                previous_version, manifest.version, "rejected_revoked_key", source, msg
            )
            raise SignatureVerificationError(msg)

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
                self._replace_database(tmp_lkg, self.lkg_path)
            finally:
                if tmp_lkg.exists():
                    try:
                        tmp_lkg.unlink()
                    except OSError:
                        pass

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
                    family=str(rule.get("family")) if rule.get("family") else None,
                    validation_tier=str(rule.get("validation_tier", "upstream_feed")),
                    expires_at=str(rule.get("expires_at", "")),
                    superseded_by=str(rule.get("superseded_by", "")),
                )
            for rev_sha in manifest.revoked_entries:
                staged_store.revoke_sha256(rev_sha, reason=f"Revoked in manifest {manifest.version}")
            for rev_rule in manifest.revoked_rules:
                staged_store.revoke_yara_rule(rev_rule, reason=f"Revoked in manifest {manifest.version}")
            for rev_key in manifest.revoked_keys:
                staged_store.revoke_key(rev_key, reason=f"Revoked in manifest {manifest.version}")
            staged_store.set_version(manifest.version)
            staged_store.record_update_event(
                previous_version,
                manifest.version,
                "applied",
                source,
                (
                    f"Applied {len(manifest.entries)} hashes, {len(manifest.yara_rules)} rules, "
                    f"revoked {len(manifest.revoked_entries) + len(manifest.revoked_rules)} indicators"
                ),
            )
            self._verify_sqlite_integrity(staged_path)
            self._replace_database(staged_path, self.store.db_path)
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

        rev_count = (
            len(manifest.revoked_entries)
            + len(manifest.revoked_rules)
            + len(manifest.revoked_keys)
        )
        return UpdateResult(
            success=True,
            previous_version=previous_version,
            active_version=self.store.version,
            entries_applied=len(manifest.entries),
            yara_rules_applied=len(manifest.yara_rules),
            source=source,
            message=f"Definitions updated to {self.store.version}",
            revocations_applied=rev_count,
            hashes_added=len(manifest.entries),
            rules_added=len(manifest.yara_rules),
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
        self.reconcile_interrupted_updates()
        if not self.lkg_path.exists():
            return False
        self._verify_sqlite_integrity(self.lkg_path)
        previous_version = self.store.version if self.store.db_path.exists() else "unknown"
        tmp_restore = self.store.db_path.with_suffix(".restore")
        self._snapshot_database(self.lkg_path, tmp_restore)
        self._verify_sqlite_integrity(tmp_restore)
        self._replace_database(tmp_restore, self.store.db_path)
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

