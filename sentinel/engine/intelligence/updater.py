"""Atomic, rollback-protected threat definition updater."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sentinel.engine.errors import (
    RollbackProtectionError,
    SignatureVerificationError,
    UpdateError,
    ValidationError,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.validator import parse_version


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
    ) -> None:
        self.store = store
        self.public_key = public_key
        self.hmac_secret = hmac_secret
        self.backup_dir = backup_dir or (store.db_path.parent / "definitions_lkg")
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.lkg_path = self.backup_dir / "definitions.lkg.db"

    def validate_remote_url(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https":
            raise UpdateError(f"Definition updates require HTTPS transport (got {parsed.scheme!r}).")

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
            tmp_lkg = self.lkg_path.with_suffix(".tmp")
            shutil.copy2(self.store.db_path, tmp_lkg)
            os.replace(tmp_lkg, self.lkg_path)

        # 4. Stage into a temporary DB, validate, then atomically swap into place
        fd, staged_name = tempfile.mkstemp(
            prefix="sentinel_stage_", suffix=".db", dir=str(self.store.db_path.parent)
        )
        os.close(fd)
        staged_path = Path(staged_name)
        try:
            if self.store.db_path.exists():
                shutil.copy2(self.store.db_path, staged_path)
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

    def restore_last_known_good(self) -> bool:
        """Restore the last-known-good snapshot if active store is corrupted or broken."""
        if not self.lkg_path.exists():
            return False
        tmp_restore = self.store.db_path.with_suffix(".restore")
        shutil.copy2(self.lkg_path, tmp_restore)
        os.replace(tmp_restore, self.store.db_path)
        return True
