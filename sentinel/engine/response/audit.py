"""Structured audit trail for Sentinel Core quarantine and remediation actions."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

_GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditRecord:
    id: int
    action: str
    entry_id: str
    original_path: str
    sha256: str
    state: str
    success: bool
    details: str
    recorded_at: str
    prev_hash: str = ""
    entry_hash: str = ""


class ResponseAuditLog:
    """Thread-safe, hash-chained SQLite audit journal for remediation & security events."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._dropped_records = 0
        self._write_errors = 0
        self._last_error: Optional[str] = None
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if row and str(row[0]).lower() == "wal":
                conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.OperationalError:
            pass
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS response_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    entry_id TEXT NOT NULL,
                    original_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    state TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    details TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    prev_hash TEXT NOT NULL DEFAULT '',
                    entry_hash TEXT NOT NULL DEFAULT ''
                )
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(response_audit_log)").fetchall()
            }
            for col_name, col_type in (
                ("prev_hash", "TEXT NOT NULL DEFAULT ''"),
                ("entry_hash", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE response_audit_log ADD COLUMN {col_name} {col_type}")
            conn.commit()

    @staticmethod
    def _compute_entry_hash(
        *,
        prev_hash: str,
        action: str,
        entry_id: str,
        original_path: str,
        sha256: str,
        state: str,
        success: bool,
        details: str,
        recorded_at: str,
    ) -> str:
        canonical = "\x1f".join(
            [
                "audit-v1",
                prev_hash,
                action,
                entry_id,
                original_path,
                sha256,
                state,
                "1" if success else "0",
                details,
                recorded_at,
            ]
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def record(
        self,
        *,
        action: str,
        entry_id: str,
        original_path: str,
        sha256: str,
        state: str,
        success: bool,
        details: str = "",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            prev_row = conn.execute(
                "SELECT entry_hash FROM response_audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = (
                str(prev_row["entry_hash"])
                if prev_row is not None and prev_row["entry_hash"]
                else _GENESIS_HASH
            )
            entry_hash = self._compute_entry_hash(
                prev_hash=prev_hash,
                action=action,
                entry_id=entry_id,
                original_path=original_path,
                sha256=sha256,
                state=state,
                success=success,
                details=details,
                recorded_at=now,
            )
            conn.execute(
                """
                INSERT INTO response_audit_log
                (action, entry_id, original_path, sha256, state, success, details, recorded_at, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action,
                    entry_id,
                    original_path,
                    sha256,
                    state,
                    1 if success else 0,
                    details,
                    now,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()

    def verify_chain(self) -> tuple[bool, Optional[str]]:
        """Verify end-to-end cryptographic hash chain integrity across all audit rows."""
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM response_audit_log ORDER BY id ASC"
            ).fetchall()

        expected_prev = _GENESIS_HASH
        for r in rows:
            row_id = int(r["id"])
            row_prev = str(r["prev_hash"] or "")
            row_hash = str(r["entry_hash"] or "")
            if not row_hash:
                return False, f"Audit row {row_id} is missing entry_hash"
            if not hmac.compare_digest(row_prev, expected_prev):
                return False, f"Audit chain break at row {row_id} (prev_hash mismatch)"
            computed = self._compute_entry_hash(
                prev_hash=row_prev,
                action=str(r["action"]),
                entry_id=str(r["entry_id"]),
                original_path=str(r["original_path"]),
                sha256=str(r["sha256"]),
                state=str(r["state"]),
                success=bool(r["success"]),
                details=str(r["details"]),
                recorded_at=str(r["recorded_at"]),
            )
            if not hmac.compare_digest(row_hash, computed):
                return False, f"Audit row {row_id} failed entry_hash integrity check"
            expected_prev = row_hash
        return True, None

    def list_recent(self, limit: int = 100) -> list[AuditRecord]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM response_audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            AuditRecord(
                id=int(r["id"]),
                action=r["action"],
                entry_id=r["entry_id"],
                original_path=r["original_path"],
                sha256=r["sha256"],
                state=r["state"],
                success=bool(r["success"]),
                details=r["details"],
                recorded_at=r["recorded_at"],
                prev_hash=str(r["prev_hash"] or ""),
                entry_hash=str(r["entry_hash"] or ""),
            )
            for r in rows
        ]

    def record_best_effort(
        self,
        *,
        action: str,
        entry_id: str,
        original_path: str,
        sha256: str,
        state: str,
        success: bool,
        details: str = "",
    ) -> bool:
        """Persist an audit entry without stalling or crashing callers on DB pressure."""
        try:
            self.record(
                action=action,
                entry_id=entry_id,
                original_path=original_path,
                sha256=sha256,
                state=state,
                success=success,
                details=details,
            )
            return True
        except Exception as exc:
            with self._lock:
                self._dropped_records += 1
                self._write_errors += 1
                self._last_error = str(exc)
            return False

    def health(self, *, verify_chain: bool = False) -> dict[str, object]:
        """Return operational health and backpressure counters for the audit journal."""
        with self._lock:
            dropped = self._dropped_records
            write_errors = self._write_errors
            last_error = self._last_error
        chain_ok: Optional[bool] = None
        chain_error: Optional[str] = None
        if verify_chain:
            chain_ok, chain_error = self.verify_chain()
        healthy = dropped == 0 and write_errors == 0 and (chain_ok is not False)
        return {
            "healthy": healthy,
            "dropped_records": dropped,
            "write_errors": write_errors,
            "last_error": last_error or chain_error,
            "chain_valid": chain_ok,
        }
