"""Durable SQLite recovery store and health state enums for real-time monitoring.

Strictly independent of PyQt6, sentinel.ui, and sentinel.core.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
import sqlite3
import threading
from typing import Any, Optional


class ProtectionHealth(str, Enum):
    """Explicit operational state of real-time protection."""

    STOPPED = "stopped"
    ACTIVE = "active"
    DEGRADED = "degraded"
    ERROR = "error"


class StartupReconcileStatus(str, Enum):
    """Truthful status of startup filesystem reconciliation."""

    NOT_RUN = "not_run"
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class PersistentRecoveryStore:
    """
    Durable SQLite store for lost-event directory recovery jobs, deterministic
    batch continuation cursors, and generation invalidation fencing.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _raw_connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _connect(self) -> sqlite3.Connection:
        conn = self._raw_connect()
        try:
            ready = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'recovery_state'"
                ).fetchone()
                is not None
            )
        except sqlite3.Error:
            ready = False
        if ready:
            return conn
        conn.close()
        self._init_schema()
        return self._raw_connect()

    def _init_schema(self) -> None:
        with self._lock, closing(self._raw_connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    generation INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_jobs (
                    directory TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    cursor_name TEXT NOT NULL DEFAULT '',
                    files_processed INTEGER NOT NULL DEFAULT 0,
                    reason TEXT NOT NULL DEFAULT '',
                    last_error TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            )
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT OR IGNORE INTO recovery_state (id, generation, updated_at)
                VALUES (1, 1, ?)
                """,
                (now,),
            )
            conn.commit()

    def get_generation(self) -> int:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()
            return int(row["generation"]) if row else 1

    def increment_generation(self, *, reset_active_jobs: bool = True) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                "UPDATE recovery_state SET generation = generation + 1, updated_at = ? WHERE id = 1",
                (now,),
            )
            new_gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            if reset_active_jobs:
                conn.execute(
                    """
                    UPDATE recovery_jobs
                    SET generation = ?, status = 'pending', cursor_name = '',
                        files_processed = 0, last_error = NULL, updated_at = ?
                    WHERE status IN ('pending', 'in_progress')
                    """,
                    (new_gen, now),
                )
            conn.commit()
            return new_gen

    def enqueue_directory(self, directory: Path | str, *, reason: str = "queue_overflow") -> int:
        dir_str = str(directory)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            existing = conn.execute(
                "SELECT generation, status, cursor_name FROM recovery_jobs WHERE directory = ?",
                (dir_str,),
            ).fetchone()
            if (
                existing is None
                or existing["status"] in ("completed", "failed")
                or int(existing["generation"]) != gen
            ):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO recovery_jobs (
                        directory, generation, status, cursor_name, files_processed,
                        reason, last_error, updated_at
                    ) VALUES (?, ?, 'pending', '', 0, ?, NULL, ?)
                    """,
                    (dir_str, gen, reason, now),
                )
            else:
                conn.execute(
                    """
                    UPDATE recovery_jobs
                    SET status = CASE WHEN status = 'in_progress' THEN 'in_progress' ELSE 'pending' END,
                        reason = ?, updated_at = ?
                    WHERE directory = ? AND generation = ?
                    """,
                    (reason, now, dir_str, gen),
                )
            conn.commit()
            return gen

    def list_active_jobs(self) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            rows = conn.execute(
                """
                SELECT directory, generation, status, cursor_name, files_processed, reason, last_error, updated_at
                FROM recovery_jobs
                WHERE status IN ('pending', 'in_progress')
                  AND generation = ?
                ORDER BY updated_at ASC, directory ASC
                """,
                (gen,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_job(self, directory: Path | str) -> Optional[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM recovery_jobs WHERE directory = ?", (str(directory),)
            ).fetchone()
            return dict(row) if row else None

    def advance_job(
        self,
        directory: str,
        *,
        expected_generation: int,
        cursor_name: str,
        files_delta: int,
        completed: bool,
        error: Optional[str] = None,
    ) -> bool:
        """
        Update recovery cursor atomically if and only if the job's generation has
        not been invalidated while the batch was in progress.
        """
        now = datetime.now(timezone.utc).isoformat()
        if error is not None:
            new_status = "failed"
        elif completed:
            new_status = "completed"
        else:
            new_status = "in_progress"

        with self._lock, closing(self._connect()) as conn:
            cur = conn.execute(
                """
                UPDATE recovery_jobs
                SET status = ?, cursor_name = ?, files_processed = files_processed + ?,
                    last_error = ?, updated_at = ?
                WHERE directory = ? AND generation = ?
                """,
                (
                    new_status,
                    cursor_name,
                    max(0, int(files_delta)),
                    error,
                    now,
                    directory,
                    int(expected_generation),
                ),
            )
            conn.commit()
            return cur.rowcount > 0

    def counts(self) -> dict[str, int]:
        with self._lock, closing(self._connect()) as conn:
            gen = int(
                conn.execute("SELECT generation FROM recovery_state WHERE id = 1").fetchone()[
                    "generation"
                ]
            )
            row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status IN ('pending', 'in_progress') AND generation = ? THEN 1 ELSE 0 END) AS pending,
                    SUM(CASE WHEN status = 'completed' AND generation = ? THEN 1 ELSE 0 END) AS completed,
                    SUM(CASE WHEN status = 'failed' AND generation = ? THEN 1 ELSE 0 END) AS failed
                FROM recovery_jobs
                """,
                (gen, gen, gen),
            ).fetchone()
            return {
                "pending": int(row["pending"] or 0) if row else 0,
                "completed": int(row["completed"] or 0) if row else 0,
                "failed": int(row["failed"] or 0) if row else 0,
            }
