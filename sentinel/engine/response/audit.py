"""Structured audit trail for Sentinel Core quarantine and remediation actions."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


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


class ResponseAuditLog:
    """Thread-safe SQLite audit journal for isolation, restore, delete, and recovery events."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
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
                    recorded_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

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
            conn.execute(
                """
                INSERT INTO response_audit_log
                (action, entry_id, original_path, sha256, state, success, details, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (action, entry_id, original_path, sha256, state, 1 if success else 0, details, now),
            )
            conn.commit()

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
            )
            for r in rows
        ]
