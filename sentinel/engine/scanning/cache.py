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


class ScanCache:
    """
    Persistent scan cache keyed by (path, size_bytes, mtime_ns, sha256, engine_version, definition_version, policy_sig).

    Transient errors, inaccessible files, skipped files, unsupported entries, and cancelled scans
    are NEVER persisted as clean results.
    """

    def __init__(self, db_path: Optional[Path] = None, max_entries: int = 20000) -> None:
        self.db_path = Path(db_path) if db_path else (app_data_dir() / "scan_cache.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_entries = max(100, int(max_entries))
        self._lock = threading.RLock()
        self._init_schema()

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
    ) -> Optional[FileScanResult]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT status, verdict, file_type, reason, evidence_json
                FROM scan_cache
                WHERE path = ? AND size_bytes = ? AND mtime_ns = ? AND sha256 = ?
                  AND engine_version = ? AND definition_version = ? AND policy_sig = ?
                """,
                (
                    str(path),
                    size_bytes,
                    mtime_ns,
                    sha256,
                    engine_version,
                    definition_version,
                    policy_sig,
                ),
            ).fetchone()
        if not row:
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
        )

    def store(
        self,
        result: FileScanResult,
        *,
        mtime_ns: int,
        engine_version: str,
        definition_version: str,
        policy_sig: str,
    ) -> None:
        if result.status.value not in CACHEABLE_OUTCOMES or not result.sha256:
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
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_cache (
                    path, size_bytes, mtime_ns, sha256,
                    engine_version, definition_version, policy_sig,
                    status, verdict, file_type, reason, evidence_json, cached_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(result.path),
                    result.size_bytes,
                    mtime_ns,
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
                ),
            )
            # Evict oldest entries if table grows beyond cap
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

    def clear(self) -> int:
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
