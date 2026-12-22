"""Persistent, HMAC-verified, version-aware SQLite scan cache with corruption recovery."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    Verdict,
)
from sentinel.engine.scanning.file_identity import normalize_sqlite_int64
from sentinel.utils.paths import app_data_dir

logger = logging.getLogger("sentinel.engine.cache")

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
    Persistent scan cache keyed by file identity (path, size_bytes, mtime_ns,
    device_id, inode, sha256, is_archive) and engine state (engine_version,
    definition_version, definition_digest, yara_digest, scan_profile, policy_sig)
    with TTL, HMAC row integrity, and automatic corruption recovery.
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
        self._thread_local = threading.local()
        self._connection_generation = 0
        self._open_connections: set[sqlite3.Connection] = set()
        self._pending_writes: list[tuple] = []
        self._batch_depth = 0
        self._batch_connection: Optional[sqlite3.Connection] = None
        self._hits = 0
        self._misses = 0
        self._stores = 0
        self._corruption_recoveries = 0
        self.journal_mode = "delete"
        self.hmac_key_path = self.db_path.parent / f".{self.db_path.stem}.hmac.key"
        self._hmac_key = self._load_or_create_hmac_key()
        self._init_schema()

    def _load_or_create_hmac_key(self) -> bytes:
        key_path = self.hmac_key_path
        if key_path.exists() and not key_path.is_symlink():
            raw = key_path.read_bytes()
            if len(raw) == 32:
                return raw
        key = secrets.token_bytes(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(key_path, flags, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(key)
        except OSError:
            pass
        return key

    def _compute_row_hmac(
        self,
        *,
        path: str,
        size_bytes: int,
        mtime_ns: int,
        device_id: int,
        inode: int,
        sha256: str,
        engine_version: str,
        definition_version: str,
        definition_digest: str,
        yara_digest: str,
        scan_profile: str,
        is_archive: bool,
        policy_sig: str,
        status: str,
        verdict: str,
        file_type: str,
        reason: str,
        evidence_json: str,
        cached_at: str,
    ) -> str:
        payload = "|".join(
            [
                "v2",
                path,
                str(normalize_sqlite_int64(size_bytes)),
                str(normalize_sqlite_int64(mtime_ns)),
                str(normalize_sqlite_int64(device_id)),
                str(normalize_sqlite_int64(inode)),
                sha256.lower(),
                engine_version,
                definition_version,
                definition_digest,
                yara_digest,
                scan_profile,
                "1" if is_archive else "0",
                policy_sig,
                status,
                verdict,
                file_type,
                reason,
                evidence_json,
                cached_at,
            ]
        )
        return hmac.new(self._hmac_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _recover_corrupt_db(self, exc: Exception) -> None:
        """Quarantine a malformed SQLite cache DB and recreate clean schema."""
        with self._lock:
            logger.warning("Recovering corrupt ScanCache database %s: %s", self.db_path, exc)
            if self._batch_connection is not None:
                try:
                    self._batch_connection.close()
                except Exception:
                    pass
                self._batch_connection = None
                self._batch_depth = 0
            self._close_all_thread_connections()
            self._pending_writes.clear()
            ts = int(time.time())
            for suffix in ("", "-wal", "-shm", "-journal"):
                candidate = Path(f"{self.db_path}{suffix}")
                if candidate.exists():
                    backup = Path(f"{self.db_path}.corrupt.{ts}{suffix}")
                    try:
                        candidate.replace(backup)
                    except OSError:
                        try:
                            candidate.unlink(missing_ok=True)
                        except OSError:
                            pass
            self._corruption_recoveries += 1
            self._init_schema(allow_recover=False)

    def _configure_connection(self, conn: sqlite3.Connection) -> None:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if row and str(row[0]).lower() == "wal":
                self.journal_mode = "wal"
                conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.OperationalError:
            # Filesystem does not support WAL shared-memory sidecars; keep default rollback journal.
            self.journal_mode = "delete"

    def _close_all_thread_connections(self) -> None:
        with self._lock:
            # Other threads retain their own threading.local values. Advance the
            # generation so they discard those stale handles on their next use.
            self._connection_generation += 1
            conns = list(self._open_connections)
            self._open_connections.clear()
            self._thread_local = threading.local()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                # sqlite3 connections created with check_same_thread=True must be
                # closed by their owning thread. The generation check below makes
                # that thread close its stale handle before opening a replacement.
                pass

    def close(self) -> None:
        """Close all cached SQLite connections owned by this ScanCache instance."""
        with self._lock:
            if self._batch_connection is not None:
                try:
                    self._batch_connection.close()
                except Exception:
                    pass
                self._batch_connection = None
                self._batch_depth = 0
        self._close_all_thread_connections()

    def _get_connection(self) -> sqlite3.Connection:
        conn: Optional[sqlite3.Connection] = getattr(self._thread_local, "conn", None)
        with self._lock:
            generation = self._connection_generation
            local_generation = getattr(self._thread_local, "generation", -1)
        if conn is not None and local_generation == generation:
            return conn
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        try:
            self._configure_connection(conn)
        except Exception:
            # On Windows an open handle prevents the corruption-recovery path
            # from atomically moving the damaged database and its sidecars.
            conn.close()
            raise
        with self._lock:
            if generation != self._connection_generation:
                # A concurrent close/recovery raced connection creation. Do not
                # publish a handle from the previous generation.
                conn.close()
                return self._get_connection()
            self._open_connections.add(conn)
            self._thread_local.conn = conn
            self._thread_local.generation = generation
        return conn

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        try:
            self._configure_connection(conn)
        except Exception:
            conn.close()
            raise
        return conn

    def _init_schema(self, *, allow_recover: bool = True) -> None:
        try:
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
                        definition_digest TEXT NOT NULL DEFAULT '',
                        yara_digest TEXT NOT NULL DEFAULT '',
                        scan_profile TEXT NOT NULL DEFAULT '',
                        is_archive INTEGER NOT NULL DEFAULT 0,
                        policy_sig TEXT NOT NULL,
                        status TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        file_type TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        evidence_json TEXT NOT NULL,
                        cached_at TEXT NOT NULL,
                        row_hmac TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (
                            path, size_bytes, mtime_ns, sha256,
                            engine_version, definition_version, policy_sig
                        )
                    );
                    CREATE INDEX IF NOT EXISTS idx_scan_cache_time ON scan_cache (cached_at);
                    CREATE TABLE IF NOT EXISTS archive_member_cache (
                        archive_sha256 TEXT NOT NULL,
                        member_path TEXT NOT NULL,
                        member_size INTEGER NOT NULL,
                        member_sha256 TEXT NOT NULL,
                        engine_version TEXT NOT NULL,
                        definition_version TEXT NOT NULL,
                        definition_digest TEXT NOT NULL DEFAULT '',
                        yara_digest TEXT NOT NULL DEFAULT '',
                        policy_sig TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        evidence_json TEXT NOT NULL,
                        cached_at TEXT NOT NULL,
                        row_hmac TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (
                            archive_sha256, member_path, member_size, member_sha256,
                            engine_version, definition_version, policy_sig
                        )
                    );
                    CREATE INDEX IF NOT EXISTS idx_archive_member_time ON archive_member_cache (cached_at);
                    """
                )
                cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(scan_cache)").fetchall()
                }
                migrations = {
                    "device_id": "ALTER TABLE scan_cache ADD COLUMN device_id INTEGER NOT NULL DEFAULT 0",
                    "inode": "ALTER TABLE scan_cache ADD COLUMN inode INTEGER NOT NULL DEFAULT 0",
                    "definition_digest": "ALTER TABLE scan_cache ADD COLUMN definition_digest TEXT NOT NULL DEFAULT ''",
                    "yara_digest": "ALTER TABLE scan_cache ADD COLUMN yara_digest TEXT NOT NULL DEFAULT ''",
                    "scan_profile": "ALTER TABLE scan_cache ADD COLUMN scan_profile TEXT NOT NULL DEFAULT ''",
                    "is_archive": "ALTER TABLE scan_cache ADD COLUMN is_archive INTEGER NOT NULL DEFAULT 0",
                    "row_hmac": "ALTER TABLE scan_cache ADD COLUMN row_hmac TEXT NOT NULL DEFAULT ''",
                }
                for col_name, ddl in migrations.items():
                    if col_name not in cols:
                        conn.execute(ddl)
                conn.commit()
        except sqlite3.DatabaseError as exc:
            if allow_recover:
                self._recover_corrupt_db(exc)
            else:
                raise

    def begin_batch(self) -> None:
        """Defer cache writes until the current scan batch has finished."""
        with self._lock:
            self._batch_depth += 1
            if self._batch_depth == 1:
                try:
                    self._batch_connection = sqlite3.connect(
                        str(self.db_path), timeout=30.0, check_same_thread=False
                    )
                    self._batch_connection.row_factory = sqlite3.Row
                except sqlite3.DatabaseError as exc:
                    self._recover_corrupt_db(exc)
                    self._batch_depth = 1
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
            except sqlite3.DatabaseError as exc:
                self._recover_corrupt_db(exc)
                with closing(self._connect()) as standalone:
                    self._write_pending(standalone, pending)
            except Exception:
                self._pending_writes = pending + self._pending_writes
                raise

    def _write_pending(self, conn: sqlite3.Connection, pending: list[tuple]) -> None:
        conn.executemany(
            """
            INSERT OR REPLACE INTO scan_cache (
                path, size_bytes, mtime_ns, device_id, inode, sha256,
                engine_version, definition_version, definition_digest, yara_digest,
                scan_profile, is_archive, policy_sig,
                status, verdict, file_type, reason, evidence_json, cached_at, row_hmac
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        definition_digest: str = "",
        yara_digest: str = "",
        scan_profile: str = "",
        is_archive: bool = False,
    ) -> Optional[FileScanResult]:
        if not sha256 or len(sha256) != 64:
            self._misses += 1
            return None
        with self._lock:
            if self._batch_depth == 0 and self._pending_writes:
                self.flush()

        norm_size = normalize_sqlite_int64(size_bytes)
        norm_mtime = normalize_sqlite_int64(mtime_ns)
        norm_dev = normalize_sqlite_int64(device_id)
        norm_ino = normalize_sqlite_int64(inode)
        arc_flag = 1 if is_archive else 0
        params = (
            str(path),
            norm_size,
            norm_mtime,
            norm_dev,
            norm_ino,
            sha256.lower(),
            engine_version,
            definition_version,
            definition_digest,
            yara_digest,
            scan_profile,
            arc_flag,
            policy_sig,
        )
        query = """
            SELECT status, verdict, file_type, reason, evidence_json, cached_at, row_hmac
            FROM scan_cache
            WHERE path = ? AND size_bytes = ? AND mtime_ns = ? AND device_id = ? AND inode = ?
              AND sha256 = ? AND engine_version = ? AND definition_version = ?
              AND definition_digest = ? AND yara_digest = ? AND scan_profile = ?
              AND is_archive = ? AND policy_sig = ?
        """
        row = None
        try:
            if self._batch_depth > 0 and self._batch_connection is not None:
                with self._lock:
                    row = self._batch_connection.execute(query, params).fetchone()
            else:
                conn = self._get_connection()
                row = conn.execute(query, params).fetchone()
        except sqlite3.DatabaseError as exc:
            self._recover_corrupt_db(exc)
            self._misses += 1
            return None

        if not row:
            self._misses += 1
            return None

        row_hmac = str(row["row_hmac"] or "")
        expected_hmac = self._compute_row_hmac(
            path=str(path),
            size_bytes=norm_size,
            mtime_ns=norm_mtime,
            device_id=norm_dev,
            inode=norm_ino,
            sha256=sha256.lower(),
            engine_version=engine_version,
            definition_version=definition_version,
            definition_digest=definition_digest,
            yara_digest=yara_digest,
            scan_profile=scan_profile,
            is_archive=bool(is_archive),
            policy_sig=policy_sig,
            status=row["status"],
            verdict=row["verdict"],
            file_type=row["file_type"],
            reason=row["reason"],
            evidence_json=row["evidence_json"],
            cached_at=row["cached_at"],
        )
        if not row_hmac or not hmac.compare_digest(row_hmac, expected_hmac):
            self._misses += 1
            return None

        if row["status"] not in CACHEABLE_OUTCOMES:
            self._misses += 1
            return None

        try:
            cached_dt = datetime.fromisoformat(row["cached_at"])
            if cached_dt.tzinfo is None:
                cached_dt = cached_dt.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - cached_dt).total_seconds() > self.ttl_seconds:
                self._misses += 1
                return None
        except Exception:
            self._misses += 1
            return None

        try:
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
                    detector_id=item.get("detector_id"),
                    detector_version=item.get("detector_version"),
                    detector_trust=item.get("detector_trust", "unknown"),
                    confidence=item.get("confidence", "unknown"),
                    validation_tier=item.get("validation_tier"),
                    definition_id=item.get("definition_id"),
                    reference=item.get("reference"),
                )
                for item in json.loads(row["evidence_json"])
            ]
        except Exception:
            self._misses += 1
            return None

        self._hits += 1
        return FileScanResult(
            path=path,
            status=FileOutcome(row["status"]),
            verdict=Verdict(row["verdict"]),
            file_type=row["file_type"],
            size_bytes=size_bytes,
            sha256=sha256.lower(),
            evidence=evidence,
            reason=row["reason"],
            cached=True,
            snapshot_consistent=True,
            device_id=device_id,
            inode=inode,
            definition_version=definition_version,
            definition_digest=definition_digest,
            yara_digest=yara_digest,
            is_archive=bool(is_archive),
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
        definition_digest: str = "",
        yara_digest: str = "",
        scan_profile: str = "",
        is_archive: Optional[bool] = None,
    ) -> None:
        comp = getattr(result, "completeness", InspectionCompleteness.COMPLETE)
        if (
            result.status.value not in CACHEABLE_OUTCOMES
            or not result.sha256
            or not result.inspection_complete
            or comp != InspectionCompleteness.COMPLETE
            or not result.file_identity_verified
            or not getattr(result, "snapshot_consistent", True)
            or bool(result.detector_errors)
            or bool(getattr(result, "incomplete_reasons", ()))
        ):
            return

        effective_is_archive = (
            bool(is_archive) if is_archive is not None else bool(getattr(result, "is_archive", False))
        )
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
                    "detector_id": ev.detector_id,
                    "detector_version": ev.detector_version,
                    "detector_trust": ev.detector_trust,
                    "confidence": ev.confidence,
                    "validation_tier": ev.validation_tier,
                    "definition_id": ev.definition_id,
                    "reference": ev.reference,
                }
                for ev in result.evidence
            ]
        )
        now = datetime.now(timezone.utc).isoformat()
        norm_size = normalize_sqlite_int64(result.size_bytes)
        norm_mtime = normalize_sqlite_int64(mtime_ns)
        norm_dev = normalize_sqlite_int64(device_id)
        norm_ino = normalize_sqlite_int64(inode)
        row_hmac = self._compute_row_hmac(
            path=str(result.path),
            size_bytes=norm_size,
            mtime_ns=norm_mtime,
            device_id=norm_dev,
            inode=norm_ino,
            sha256=result.sha256.lower(),
            engine_version=engine_version,
            definition_version=definition_version,
            definition_digest=definition_digest,
            yara_digest=yara_digest,
            scan_profile=scan_profile,
            is_archive=effective_is_archive,
            policy_sig=policy_sig,
            status=result.status.value,
            verdict=result.verdict.value,
            file_type=result.file_type,
            reason=result.reason,
            evidence_json=evidence_payload,
            cached_at=now,
        )
        row = (
            str(result.path),
            norm_size,
            norm_mtime,
            norm_dev,
            norm_ino,
            result.sha256.lower(),
            engine_version,
            definition_version,
            definition_digest,
            yara_digest,
            scan_profile,
            1 if effective_is_archive else 0,
            policy_sig,
            result.status.value,
            result.verdict.value,
            result.file_type,
            result.reason,
            evidence_payload,
            now,
            row_hmac,
        )
        with self._lock:
            self._pending_writes.append(row)
            self._stores += 1
            flush_now = self._batch_depth == 0
        if flush_now:
            self.flush()

    def _compute_member_hmac(
        self,
        *,
        archive_sha256: str,
        member_path: str,
        member_size: int,
        member_sha256: str,
        engine_version: str,
        definition_version: str,
        definition_digest: str,
        yara_digest: str,
        policy_sig: str,
        verdict: str,
        reason: str,
        evidence_json: str,
        cached_at: str,
    ) -> str:
        payload = "|".join(
            [
                "member-v1",
                archive_sha256.lower(),
                member_path,
                str(normalize_sqlite_int64(member_size)),
                member_sha256.lower(),
                engine_version,
                definition_version,
                definition_digest,
                yara_digest,
                policy_sig,
                verdict,
                reason,
                evidence_json,
                cached_at,
            ]
        )
        return hmac.new(self._hmac_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def lookup_archive_member(
        self,
        *,
        archive_sha256: str,
        member_path: str,
        member_size: int,
        member_sha256: str,
        engine_version: str,
        definition_version: str,
        policy_sig: str,
        definition_digest: str = "",
        yara_digest: str = "",
    ) -> Optional[dict[str, object]]:
        if not archive_sha256 or not member_sha256 or len(member_sha256) != 64:
            self._misses += 1
            return None
        norm_size = normalize_sqlite_int64(member_size)
        params = (
            archive_sha256.lower(),
            member_path,
            norm_size,
            member_sha256.lower(),
            engine_version,
            definition_version,
            definition_digest,
            yara_digest,
            policy_sig,
        )
        query = """
            SELECT verdict, reason, evidence_json, cached_at, row_hmac
            FROM archive_member_cache
            WHERE archive_sha256 = ? AND member_path = ? AND member_size = ?
              AND member_sha256 = ? AND engine_version = ? AND definition_version = ?
              AND definition_digest = ? AND yara_digest = ? AND policy_sig = ?
        """
        row = None
        try:
            conn = self._get_connection()
            row = conn.execute(query, params).fetchone()
        except sqlite3.DatabaseError as exc:
            self._recover_corrupt_db(exc)
            self._misses += 1
            return None
        if not row:
            self._misses += 1
            return None
        expected = self._compute_member_hmac(
            archive_sha256=archive_sha256.lower(),
            member_path=member_path,
            member_size=norm_size,
            member_sha256=member_sha256.lower(),
            engine_version=engine_version,
            definition_version=definition_version,
            definition_digest=definition_digest,
            yara_digest=yara_digest,
            policy_sig=policy_sig,
            verdict=row["verdict"],
            reason=row["reason"],
            evidence_json=row["evidence_json"],
            cached_at=row["cached_at"],
        )
        if not row["row_hmac"] or not hmac.compare_digest(str(row["row_hmac"]), expected):
            self._misses += 1
            return None
        try:
            cached_dt = datetime.fromisoformat(row["cached_at"])
            if cached_dt.tzinfo is None:
                cached_dt = cached_dt.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - cached_dt).total_seconds() > self.ttl_seconds:
                self._misses += 1
                return None
        except Exception:
            self._misses += 1
            return None
        self._hits += 1
        return {
            "verdict": row["verdict"],
            "reason": row["reason"],
            "evidence": json.loads(row["evidence_json"]),
            "cached": True,
        }

    def store_archive_member(
        self,
        *,
        archive_sha256: str,
        member_path: str,
        member_size: int,
        member_sha256: str,
        engine_version: str,
        definition_version: str,
        policy_sig: str,
        verdict: str,
        reason: str = "",
        evidence: Optional[list[dict[str, object]]] = None,
        definition_digest: str = "",
        yara_digest: str = "",
    ) -> None:
        if (
            not archive_sha256
            or not member_sha256
            or len(member_sha256) != 64
            or verdict not in CACHEABLE_OUTCOMES
        ):
            return
        norm_size = normalize_sqlite_int64(member_size)
        ev_json = json.dumps(list(evidence or []))
        now = datetime.now(timezone.utc).isoformat()
        row_hmac = self._compute_member_hmac(
            archive_sha256=archive_sha256.lower(),
            member_path=member_path,
            member_size=norm_size,
            member_sha256=member_sha256.lower(),
            engine_version=engine_version,
            definition_version=definition_version,
            definition_digest=definition_digest,
            yara_digest=yara_digest,
            policy_sig=policy_sig,
            verdict=verdict,
            reason=reason,
            evidence_json=ev_json,
            cached_at=now,
        )
        try:
            with self._lock, closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO archive_member_cache (
                        archive_sha256, member_path, member_size, member_sha256,
                        engine_version, definition_version, definition_digest, yara_digest,
                        policy_sig, verdict, reason, evidence_json, cached_at, row_hmac
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        archive_sha256.lower(),
                        member_path,
                        norm_size,
                        member_sha256.lower(),
                        engine_version,
                        definition_version,
                        definition_digest,
                        yara_digest,
                        policy_sig,
                        verdict,
                        reason,
                        ev_json,
                        now,
                        row_hmac,
                    ),
                )
                conn.commit()
                self._stores += 1
        except sqlite3.DatabaseError as exc:
            self._recover_corrupt_db(exc)

    def clear(self) -> int:
        with self._lock:
            pending_count = len(self._pending_writes)
            self._pending_writes.clear()
            try:
                with closing(self._connect()) as conn:
                    row = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()
                    row_m = conn.execute("SELECT COUNT(*) FROM archive_member_cache").fetchone()
                    count = (
                        (int(row[0]) if row else 0)
                        + (int(row_m[0]) if row_m else 0)
                        + pending_count
                    )
                    conn.execute("DELETE FROM scan_cache")
                    conn.execute("DELETE FROM archive_member_cache")
                    conn.commit()
                    return count
            except sqlite3.DatabaseError as exc:
                self._recover_corrupt_db(exc)
                return pending_count

    def count(self) -> int:
        try:
            with self._lock, closing(self._connect()) as conn:
                row = conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()
                return int(row[0]) if row else 0
        except sqlite3.DatabaseError as exc:
            self._recover_corrupt_db(exc)
            return 0

    def member_count(self) -> int:
        try:
            with self._lock, closing(self._connect()) as conn:
                row = conn.execute("SELECT COUNT(*) FROM archive_member_cache").fetchone()
                return int(row[0]) if row else 0
        except sqlite3.DatabaseError as exc:
            self._recover_corrupt_db(exc)
            return 0

    def stats(self) -> dict[str, int | str]:
        """Return dual-cache operational statistics including corruption recoveries and journal mode."""
        with self._lock:
            return {
                "entries": self.count(),
                "archive_member_entries": self.member_count(),
                "hits": self._hits,
                "misses": self._misses,
                "stores": self._stores,
                "corruption_recoveries": self._corruption_recoveries,
                "journal_mode": self.journal_mode,
            }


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
        if _shared_cache_instance is not None:
            _shared_cache_instance.close()
        _shared_cache_instance = None
