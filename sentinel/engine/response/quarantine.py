"""Recoverable, encrypted, state-machine quarantine service for Sentinel Core."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import uuid
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentinel.engine.errors import (
    QuarantineCollisionError,
    QuarantineError,
    QuarantineIntegrityError,
)
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.scanning.file_reader import compute_sha256_streaming

ENVELOPE_MAGIC = b"SENTQUAR1"


class QuarantineState(str, Enum):
    PENDING = "pending"
    STORED = "stored"
    VERIFIED = "verified"
    RESTORE_PENDING = "restore_pending"
    RESTORED = "restored"
    DELETED = "deleted"
    FAILED = "failed"


@dataclass
class QuarantineEntry:
    entry_id: str
    original_path: str
    storage_path: str
    filename: str
    sha256: str
    size_bytes: int
    verdict: str
    reason: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    state: QuarantineState = QuarantineState.PENDING
    encrypted: bool = True
    created_at: str = ""
    updated_at: str = ""


def _restrict_file_permissions(path: Path) -> None:
    """Apply restrictive permissions to isolated artifacts and key files."""
    try:
        if os.name != "nt":
            os.chmod(path, 0o600)
        else:  # pragma: no cover
            os.chmod(path, 0o600)
    except OSError:
        pass


def _restore_normal_permissions(path: Path) -> None:
    try:
        if os.name != "nt":
            os.chmod(path, 0o644)
    except OSError:
        pass


class RecoverableQuarantineService:
    """
    Transactional quarantine manager preventing orphaned files, accidental execution,
    silent overwrites on restore, and unverified corruption.
    """

    def __init__(
        self,
        vault_dir: Path,
        *,
        db_path: Optional[Path] = None,
        encrypt: bool = True,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = Path(db_path) if db_path else (self.vault_dir / "quarantine_index.db")
        self.encrypt = encrypt
        self._lock = threading.RLock()
        self.audit = ResponseAuditLog(self.db_path)
        self._key_path = self.vault_dir / ".vault.key"
        self._key = self._load_or_create_key() if encrypt else b""
        self._init_schema()

    def _load_or_create_key(self) -> bytes:
        if self._key_path.exists():
            raw = self._key_path.read_bytes()
            if len(raw) == 32:
                _restrict_file_permissions(self._key_path)
                return raw
        key = secrets.token_bytes(32)
        tmp_key = self._key_path.with_suffix(".tmp")
        tmp_key.write_bytes(key)
        _restrict_file_permissions(tmp_key)
        os.replace(tmp_key, self._key_path)
        _restrict_file_permissions(self._key_path)
        return key

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantine_entries (
                    entry_id TEXT PRIMARY KEY,
                    original_path TEXT NOT NULL,
                    storage_path TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    encrypted INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_entry(self, row: sqlite3.Row) -> QuarantineEntry:
        return QuarantineEntry(
            entry_id=row["entry_id"],
            original_path=row["original_path"],
            storage_path=row["storage_path"],
            filename=row["filename"],
            sha256=row["sha256"],
            size_bytes=int(row["size_bytes"]),
            verdict=row["verdict"],
            reason=row["reason"],
            evidence=json.loads(row["evidence_json"]),
            state=QuarantineState(row["state"]),
            encrypted=bool(row["encrypted"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _encode_payload(self, plaintext: bytes, sha256_hex: str) -> bytes:
        if not self.encrypt:
            return plaintext
        nonce = secrets.token_bytes(12)
        aes = AESGCM(self._key)
        ciphertext = aes.encrypt(nonce, plaintext, sha256_hex.encode("ascii"))
        return ENVELOPE_MAGIC + nonce + ciphertext

    def _decode_payload(self, stored: bytes, sha256_hex: str, encrypted: bool) -> bytes:
        if not encrypted:
            return stored
        if not stored.startswith(ENVELOPE_MAGIC) or len(stored) < len(ENVELOPE_MAGIC) + 12 + 16:
            raise QuarantineIntegrityError("Corrupt or unrecognized quarantine envelope header.")
        nonce_start = len(ENVELOPE_MAGIC)
        nonce = stored[nonce_start : nonce_start + 12]
        ciphertext = stored[nonce_start + 12 :]
        aes = AESGCM(self._key)
        try:
            return aes.decrypt(nonce, ciphertext, sha256_hex.encode("ascii"))
        except Exception as exc:
            raise QuarantineIntegrityError(
                f"Quarantine payload authentication failed: {exc}"
            ) from exc

    def _set_state(self, entry_id: str, state: QuarantineState) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                "UPDATE quarantine_entries SET state = ?, updated_at = ? WHERE entry_id = ?",
                (state.value, now, entry_id),
            )
            conn.commit()

    def isolate(
        self,
        file_path: Path | str,
        *,
        verdict: str = "malicious",
        reason: str = "",
        evidence: Optional[list[dict[str, Any]]] = None,
        remove_source: bool = True,
    ) -> QuarantineEntry:
        """
        Safely isolate a file into non-executable encrypted storage with journaled state transitions.
        If DB persistence or verification fails, temporary vault files are rolled back cleanly so the
        source file is never silently orphaned.
        """
        source = Path(file_path)
        if not source.exists() or source.is_symlink() or not source.is_file():
            raise QuarantineError(f"Source file is missing or unsafe to quarantine: {source}")

        sha256_hex, size_bytes = compute_sha256_streaming(source)
        entry_id = str(uuid.uuid4())
        # Opaque non-executable storage name (.quar extension)
        storage_path = self.vault_dir / f"{entry_id}.quar"
        staging_path = self.vault_dir / f"{entry_id}.quar.tmp"
        now = datetime.now(timezone.utc).isoformat()
        evidence_json = json.dumps(evidence or [])

        try:
            raw_bytes = source.read_bytes()
            encoded = self._encode_payload(raw_bytes, sha256_hex)
            staging_path.write_bytes(encoded)
            _restrict_file_permissions(staging_path)

            # Record PENDING state in journal BEFORE removing source
            with self._lock, closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO quarantine_entries (
                        entry_id, original_path, storage_path, filename, sha256, size_bytes,
                        verdict, reason, evidence_json, state, encrypted, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        str(source),
                        str(storage_path),
                        source.name,
                        sha256_hex,
                        size_bytes,
                        verdict,
                        reason,
                        evidence_json,
                        QuarantineState.PENDING.value,
                        1 if self.encrypt else 0,
                        now,
                        now,
                    ),
                )
                conn.commit()

            # Verify staged payload decodes back to exact source SHA-256 before deleting source
            decoded = self._decode_payload(staging_path.read_bytes(), sha256_hex, self.encrypt)
            if hashlib.sha256(decoded).hexdigest().lower() != sha256_hex:
                raise QuarantineIntegrityError("Post-staging hash verification mismatch.")

            os.replace(staging_path, storage_path)
            _restrict_file_permissions(storage_path)
            self._set_state(entry_id, QuarantineState.STORED)

            if remove_source:
                source.unlink()

            self._set_state(entry_id, QuarantineState.VERIFIED)
            self.audit.record(
                action="isolate",
                entry_id=entry_id,
                original_path=str(source),
                sha256=sha256_hex,
                state=QuarantineState.VERIFIED.value,
                success=True,
                details=reason,
            )
            entry = self.get_entry(entry_id)
            if entry is None:  # pragma: no cover
                raise QuarantineError("Entry disappeared immediately after commit.")
            return entry
        except Exception as exc:
            # Clean up partial staging files on failure so source remains intact unless unlinked
            for cleanup in (staging_path, storage_path):
                if cleanup.exists() and source.exists():
                    try:
                        cleanup.unlink()
                    except OSError:
                        pass
            try:
                self.audit.record(
                    action="isolate",
                    entry_id=entry_id,
                    original_path=str(source),
                    sha256=sha256_hex,
                    state=QuarantineState.FAILED.value,
                    success=False,
                    details=str(exc),
                )
            except Exception:
                pass
            if isinstance(exc, QuarantineError):
                raise
            raise QuarantineError(f"Failed isolating {source}: {exc}") from exc

    def verify_entry_integrity(self, entry_id: str) -> bool:
        entry = self.get_entry(entry_id)
        if not entry:
            return False
        storage = Path(entry.storage_path)
        if not storage.exists():
            return False
        try:
            decoded = self._decode_payload(storage.read_bytes(), entry.sha256, entry.encrypted)
        except QuarantineIntegrityError:
            return False
        return hashlib.sha256(decoded).hexdigest().lower() == entry.sha256

    def restore(self, entry_id: str, *, overwrite: bool = False) -> Path:
        entry = self.get_entry(entry_id)
        if not entry:
            raise QuarantineError(f"Quarantine entry not found: {entry_id}")
        if entry.state not in (
            QuarantineState.STORED,
            QuarantineState.VERIFIED,
            QuarantineState.RESTORE_PENDING,
        ):
            raise QuarantineError(f"Entry {entry_id} is in non-restorable state: {entry.state.value}")

        storage = Path(entry.storage_path)
        if not storage.exists():
            raise QuarantineError(f"Quarantined payload missing on disk: {storage}")

        destination = Path(entry.original_path)
        if destination.exists() and not overwrite:
            raise QuarantineCollisionError(
                f"Restore destination already exists: {destination}"
            )

        decoded = self._decode_payload(storage.read_bytes(), entry.sha256, entry.encrypted)
        actual_sha256 = hashlib.sha256(decoded).hexdigest().lower()
        if actual_sha256 != entry.sha256:
            raise QuarantineIntegrityError(
                f"Stored payload SHA-256 mismatch ({actual_sha256} != {entry.sha256})"
            )

        self._set_state(entry_id, QuarantineState.RESTORE_PENDING)
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = destination.parent / f".sentinel_restore_{uuid.uuid4().hex}"
        try:
            tmp_dest.write_bytes(decoded)
            _restore_normal_permissions(tmp_dest)
            os.replace(tmp_dest, destination)
            self._set_state(entry_id, QuarantineState.RESTORED)
            if storage.exists():
                storage.unlink()
            self.audit.record(
                action="restore",
                entry_id=entry_id,
                original_path=entry.original_path,
                sha256=entry.sha256,
                state=QuarantineState.RESTORED.value,
                success=True,
                details="Integrity verified and restored",
            )
            return destination
        except Exception as exc:
            if tmp_dest.exists():
                try:
                    tmp_dest.unlink()
                except OSError:
                    pass
            if storage.exists():
                self._set_state(entry_id, QuarantineState.VERIFIED)
            raise QuarantineError(f"Failed restoring {entry.filename}: {exc}") from exc

    def delete(self, entry_id: str, *, confirmed: bool = False) -> bool:
        if not confirmed:
            raise QuarantineError("Permanent deletion requires explicit confirmation (confirmed=True).")
        entry = self.get_entry(entry_id)
        if not entry:
            return False
        storage = Path(entry.storage_path)
        if storage.exists():
            storage.unlink()
        self._set_state(entry_id, QuarantineState.DELETED)
        self.audit.record(
            action="delete",
            entry_id=entry_id,
            original_path=entry.original_path,
            sha256=entry.sha256,
            state=QuarantineState.DELETED.value,
            success=True,
            details="Permanently deleted quarantined payload",
        )
        return True

    def get_entry(self, entry_id: str) -> Optional[QuarantineEntry]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM quarantine_entries WHERE entry_id = ?", (entry_id,)
            ).fetchone()
        return self._row_to_entry(row) if row else None

    def list_entries(self, *, active_only: bool = True) -> list[QuarantineEntry]:
        query = "SELECT * FROM quarantine_entries"
        if active_only:
            query += " WHERE state IN ('pending', 'stored', 'verified', 'restore_pending')"
        query += " ORDER BY created_at DESC"
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_entry(r) for r in rows]
