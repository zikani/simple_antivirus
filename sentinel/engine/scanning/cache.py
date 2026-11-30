"""Persistent, version-aware SQLite scan cache for Sentinel Core."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    Verdict,
)
from sentinel.utils.paths import app_data_dir

CACHEABLE_OUTCOMES = frozenset(
    {
        FileOutcome.CLEAN.value,
        FileOutcome.SUSPICIOUS.value,
        FileOutcome.MALICIOUS.value,
        FileOutcome.TEST_ARTIFACT.value,
    }
)


DEFAULT_CACHE_TTL_SECONDS = 7 * 86400


class ScanCache:
    """
    Persistent scan cache keyed by (path, size_bytes, mtime_ns, device_id, inode, sha256,
    engine_version, definition_version, policy_sig) with freshness TTL & completeness guard.

    Incomplete inspections, detector errors, inaccessible/skipped/unsupported/cancelled scans,
    and mid-scan identity mutations are NEVER persisted as clean results.
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        max_entries: int = 20000,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
    ) -> None:
        self.db_path = Path(db_path) if db_path else (app_data_dir() / "scan_cache.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_entries = max(100, int(max_entries))
        self.ttl_seconds = max(1, int(ttl_seconds))
        self._lock = threading.RLock()
        self._pending_writes: list[tuple] = []
        self._batch_depth = 0
        self._batch_connection: Optional[sqlite3.Connection] = None
        self._init_schema()

    def begin_batch(self) -> None:
        """Defer cache writes until the current scan batch has finished."""
        with self._lock:
            self._batch_depth += 1
            if self._batch_depth == 1:
                self._batch_connection = sqlite3.connect(
                    str(self.db_path), timeout=30.0, check_same_thread=False
                )
                self._batch_connection.row_factory = sqlite3.Row

    def end_batch(self) -> None:
        """Finish a scan batch, persist writes, and close its shared SQLite connection."""
        with self._lock:
            if self._batch_depth > 0:
                self._batch_depth -= 1
            should_flush = self._batch_depth == 0
        if should_flush:
            try:
                self.flush()
            finally:
                with self._lock:
                    if self._batch_connection is not None:
                        self._batch_connection.close()
                        self._batch_connection = None

    def flush(self) -> None:
        """Persist pending cache entries with one executemany transaction."""
        with self._lock:
            if not self._pending_writes:
                return
            pending = self._pending_writes
            self._pending_writes = []
            try:
                conn = self._batch_connection
                if conn is None:
                    with closing(self._connect()) as standalone:
                        self._write_pending(standalone, pending)
                else:
                    self._write_pending(conn, pending)
            except Exception:
                self._pending_writes = pending + self._pending_writes
                raise

    def _write_pending(self, conn: sqlite3.Connection, pending: list[tuple]) -> None:
        conn.executemany(
            """
            INSERT OR REPLACE INTO scan_cache (
                path, size_bytes, mtime_ns, device_id, inode, sha256,
                engine_version, definition_version, policy_sig,
                status, verdict, file_type, reason, evidence_json, cached_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            pending,
        )
        row = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()
        if row and row[0] > self.max_entries:
            excess = row[0] - self.max_entries
            conn.execute(
                """
                DELETE FROM scan_cache WHERE rowid IN (
                    SELECT rowid FROM scan_cache ORDER BY cached_at ASC LIMIT ?
                )
                """,
                (excess,),
            )
        conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_cache (
                    path TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    device_id INTEGER NOT NULL DEFAULT 0,
                    inode INTEGER NOT NULL DEFAULT 0,
                    sha256 TEXT NOT NULL,
                    engine_version TEXT NOT NULL,
                    definition_version TEXT NOT NULL,
                    policy_sig TEXT NOT NULL,
                    status TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    file_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    cached_at TEXT NOT NULL,
                    PRIMARY KEY (
                        path, size_bytes, mtime_ns, sha256,
                        engine_version, definition_version, policy_sig
                    )
                );
                CREATE INDEX IF NOT EXISTS idx_scan_cache_time ON scan_cache (cached_at);
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(scan_cache)").fetchall()
            }
            if "device_id" not in cols:
                conn.execute("ALTER TABLE scan_cache ADD COLUMN device_id INTEGER NOT NULL DEFAULT 0")
            if "inode" not in cols:
                conn.execute("ALTER TABLE scan_cache ADD COLUMN inode INTEGER NOT NULL DEFAULT 0")
            conn.commit()

    def lookup(
        self,
        *,
        path: Path,
        size_bytes: int,
        mtime_ns: int,
        sha256: str,
        engine_version: str,
        definition_version: str,
        policy_sig: str,
        device_id: int = 0,
        inode: int = 0,
    ) -> Optional[FileScanResult]:
        with self._lock:
            if self._batch_depth == 0 and self._pending_writes:
                self.flush()
        params = (
            str(path), size_bytes, mtime_ns, int(device_id), int(inode), sha256,
            engine_version, definition_version, policy_sig,
        )
        query = """
            SELECT status, verdict, file_type, reason, evidence_json, cached_at
            FROM scan_cache
            WHERE path = ? AND size_bytes = ? AND mtime_ns = ? AND device_id = ? AND inode = ?
              AND sha256 = ? AND engine_version = ? AND definition_version = ? AND policy_sig = ?
        """
        with self._lock:
            if self._batch_depth > 0 and self._batch_connection is not None:
                row = self._batch_connection.execute(query, params).fetchone()
            else:
                with closing(self._connect()) as conn:
                    row = conn.execute(query, params).fetchone()
        if not row:
            return None

        try:
            cached_dt = datetime.fromisoformat(row["cached_at"])
            if cached_dt.tzinfo is None:
                cached_dt = cached_dt.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - cached_dt).total_seconds() > self.ttl_seconds:
                return None
        except Exception:
            return None

        evidence = [
            DetectionEvidence(
                engine=item["engine"],
                engine_version=item["engine_version"],
                identifier=item["identifier"],
                category=item["category"],
                strength=EvidenceStrength(item["strength"]),
                description=item["description"],
                file_hash=item.get("file_hash"),
                source=item.get("source"),
                definition_version=item.get("definition_version"),
                metadata=item.get("metadata", {}),
            )
            for item in json.loads(row["evidence_json"])
        ]
        return FileScanResult(
            path=path,
            status=FileOutcome(row["status"]),
            verdict=Verdict(row["verdict"]),
            file_type=row["file_type"],
            size_bytes=size_bytes,
            sha256=sha256,
            evidence=evidence,
            reason=row["reason"],
            cached=True,
            device_id=device_id,
            inode=inode,
        )

    def store(
        self,
        result: FileScanResult,
        *,
        mtime_ns: int,
        engine_version: str,
        definition_version: str,
        policy_sig: str,
        device_id: int = 0,
        inode: int = 0,
    ) -> None:
        if (
            result.status.value not in CACHEABLE_OUTCOMES
            or not result.sha256
            or not result.inspection_complete
            or not result.file_identity_verified
            or bool(result.detector_errors)
        ):
            return

        evidence_payload = json.dumps(
            [
                {
                    "engine": ev.engine,
                    "engine_version": ev.engine_version,
                    "identifier": ev.identifier,
                    "category": ev.category,
                    "strength": ev.strength.value,
                    "description": ev.description,
                    "file_hash": ev.file_hash,
                    "source": ev.source,
                    "definition_version": ev.definition_version,
                    "metadata": ev.metadata,
                }
                for ev in result.evidence
            ]
        )
        now = datetime.now(timezone.utc).isoformat()
        row = (
            str(result.path),
            result.size_bytes,
            mtime_ns,
            int(device_id),
            int(inode),
            result.sha256,
            engine_version,
            definition_version,
            policy_sig,
            result.status.value,
            result.verdict.value,
            result.file_type,
            result.reason,
            evidence_payload,
            now,
        )
        with self._lock:
            self._pending_writes.append(row)
            flush_now = self._batch_depth == 0
        if flush_now:
            self.flush()

    def clear(self) -> int:
        self.flush()
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()
            count = int(row[0]) if row else 0
            conn.execute("DELETE FROM scan_cache")
            conn.commit()
            return count

    def count(self) -> int:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()
            return int(row[0]) if row else 0


_shared_cache_lock = threading.Lock()
_shared_cache_instance: Optional[ScanCache] = None


def get_shared_scan_cache() -> ScanCache:
    """Return the process-wide shared ScanCache instance."""
    global _shared_cache_instance
    with _shared_cache_lock:
        if _shared_cache_instance is None:
            _shared_cache_instance = ScanCache()
        return _shared_cache_instance


def reset_shared_scan_cache() -> None:
    """Reset the cached singleton (primarily for test isolation)."""
    global _shared_cache_instance
    with _shared_cache_lock:
        _shared_cache_instance = None
