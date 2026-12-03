"""Versioned SQLite threat definition store with provenance."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.errors import DefinitionError, ValidationError
from sentinel.engine.intelligence.validator import (
    parse_version,
    parse_yara_metadata,
    validate_definition_entry,
    validate_sha256,
    validate_yara_rule,
)


@dataclass(frozen=True)
class HashDefinition:
    sha256: str
    category: str
    family: str
    source: str
    identifier: str
    version: str
    added_at: str
    review_status: str = "verified"


@dataclass(frozen=True)
class YaraRuleDefinition:
    rule_name: str
    rule_content: str
    source: str
    rationale: str
    version: str
    review_status: str
    severity: str
    enabled: bool = True
    family: str = "generic"


class DefinitionStore:
    """Thread-safe, validated definition repository stored in SQLite."""

    def __init__(self, db_path: Path, json_seed_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._indicator_cache: dict[str, tuple[str, ...]] = {}
        self._sha_cache: dict[str, Optional[HashDefinition]] = {}
        self._sha_cache_loaded = False
        self._version_cache: Optional[str] = None
        self._init_schema()
        if json_seed_path is not None and json_seed_path.exists():
            if self.is_empty():
                self.import_json_baseline(json_seed_path)
            else:
                self.sync_from_json_baseline(json_seed_path, force=False)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS engine_metadata (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sha256_definitions (
                    sha256 TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    family TEXT NOT NULL,
                    source TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    version TEXT NOT NULL,
                    added_at TEXT NOT NULL,
                    review_status TEXT NOT NULL DEFAULT 'verified',
                    enabled INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS yara_definitions (
                    rule_name TEXT PRIMARY KEY,
                    rule_content TEXT NOT NULL,
                    source TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    version TEXT NOT NULL,
                    review_status TEXT NOT NULL DEFAULT 'verified',
                    severity TEXT NOT NULL DEFAULT 'suspicious',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    added_at TEXT NOT NULL,
                    family TEXT NOT NULL DEFAULT 'generic'
                );
                CREATE TABLE IF NOT EXISTS contextual_indicators (
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    description TEXT,
                    PRIMARY KEY (kind, value)
                );
                CREATE TABLE IF NOT EXISTS update_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    from_version TEXT NOT NULL,
                    to_version TEXT NOT NULL,
                    status TEXT NOT NULL,
                    source TEXT NOT NULL,
                    details TEXT,
                    recorded_at TEXT NOT NULL
                );
                """
            )
            yara_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(yara_definitions)").fetchall()
            }
            if "family" not in yara_cols:
                conn.execute(
                    "ALTER TABLE yara_definitions ADD COLUMN family TEXT NOT NULL DEFAULT 'generic'"
                )
            conn.commit()

    def clear_caches(self) -> None:
        """Invalidate read-through caches after a definition database replacement."""
        with self._lock:
            self._indicator_cache.clear()
            self._sha_cache.clear()
            self._sha_cache_loaded = False
            self._version_cache = None

    def is_empty(self) -> bool:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) FROM engine_metadata").fetchone()
            return row[0] == 0

    @property
    def version(self) -> str:
        # Most scan workers consult the definition version for cache metadata.
        # Keep it in memory and invalidate it explicitly after database replacement.
        with self._lock:
            if self._version_cache is None:
                with closing(self._connect()) as conn:
                    row = conn.execute(
                        "SELECT version FROM engine_metadata WHERE id = 1"
                    ).fetchone()
                self._version_cache = str(row["version"]) if row else "1.0.0"
            return self._version_cache

    @property
    def last_updated(self) -> Optional[str]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT updated_at FROM engine_metadata WHERE id = 1").fetchone()
            return str(row["updated_at"]) if row else None

    def set_version(self, version: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO engine_metadata (id, version, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at
                """,
                (version, now),
            )
            conn.commit()
        with self._lock:
            self._version_cache = version

    def add_sha256_definition(self, entry: dict[str, Any]) -> HashDefinition:
        validated = validate_definition_entry(entry)
        with self._lock:
            if self._sha_cache_loaded:
                self._sha_cache[validated["sha256"]] = (
                    None if validated["review_status"] == "disabled" else HashDefinition(
                        sha256=validated["sha256"],
                        category=validated["category"],
                        family=validated["family"],
                        source=validated["source"],
                        identifier=validated["identifier"],
                        version=validated["version"],
                        added_at=validated["added_at"] or datetime.now(timezone.utc).isoformat(),
                        review_status=validated["review_status"],
                    )
                )
            else:
                self._sha_cache.pop(validated["sha256"], None)
        added_at = validated["added_at"] or datetime.now(timezone.utc).isoformat()
        enabled = 0 if validated["review_status"] == "disabled" else 1
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO sha256_definitions
                (sha256, category, family, source, identifier, version, added_at, review_status, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    category = excluded.category,
                    family = excluded.family,
                    source = excluded.source,
                    identifier = excluded.identifier,
                    version = excluded.version,
                    added_at = excluded.added_at,
                    review_status = excluded.review_status,
                    enabled = excluded.enabled
                """,
                (
                    validated["sha256"],
                    validated["category"],
                    validated["family"],
                    validated["source"],
                    validated["identifier"],
                    validated["version"],
                    added_at,
                    validated["review_status"],
                    enabled,
                ),
            )
            conn.commit()
        return HashDefinition(
            sha256=validated["sha256"],
            category=validated["category"],
            family=validated["family"],
            source=validated["source"],
            identifier=validated["identifier"],
            version=validated["version"],
            added_at=added_at,
            review_status=validated["review_status"],
        )

    def lookup_sha256(self, sha256_hex: str) -> Optional[HashDefinition]:
        normalized = sha256_hex.strip().lower()
        if len(normalized) != 64:
            return None
        from sentinel.engine.intelligence.validator import DISALLOWED_TRIVIAL_SHA256
        if normalized in DISALLOWED_TRIVIAL_SHA256:
            return None
        # Load the enabled hash index once. The store is updated atomically and
        # clear_caches() invalidates this snapshot after imports/reloads.
        with self._lock:
            if not self._sha_cache_loaded:
                with closing(self._connect()) as conn:
                    rows = conn.execute(
                        """
                        SELECT sha256, category, family, source, identifier, version, added_at, review_status
                        FROM sha256_definitions
                        WHERE enabled = 1 AND review_status != 'disabled'
                        """
                    ).fetchall()
                self._sha_cache = {
                    str(row["sha256"]): HashDefinition(
                        sha256=row["sha256"],
                        category=row["category"],
                        family=row["family"],
                        source=row["source"],
                        identifier=row["identifier"],
                        version=row["version"],
                        added_at=row["added_at"],
                        review_status=row["review_status"],
                    )
                    for row in rows
                }
                self._sha_cache_loaded = True
            return self._sha_cache.get(normalized)

    def get_sha256_definitions(self, only_enabled: bool = True) -> list[HashDefinition]:
        query = (
            "SELECT sha256, category, family, source, identifier, version, added_at, review_status "
            "FROM sha256_definitions"
        )
        if only_enabled:
            query += " WHERE enabled = 1 AND review_status != 'disabled'"
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query).fetchall()
        return [
            HashDefinition(
                sha256=r["sha256"],
                category=r["category"],
                family=r["family"],
                source=r["source"],
                identifier=r["identifier"],
                version=r["version"],
                added_at=r["added_at"],
                review_status=r["review_status"],
            )
            for r in rows
        ]

    def add_yara_rule(
        self,
        rule_name: str,
        rule_content: str,
        *,
        source: str = "Sentinel Builtin",
        rationale: str = "",
        version: str = "1.0.0",
        review_status: str = "verified",
        severity: str = "suspicious",
        enabled: bool = True,
        family: Optional[str] = None,
    ) -> YaraRuleDefinition:
        validate_yara_rule(rule_name, rule_content)
        parsed_meta = parse_yara_metadata(rule_content)
        resolved_family = (family or parsed_meta.get("family") or rule_name).strip() or "generic"
        now = datetime.now(timezone.utc).isoformat()
        is_enabled = enabled and review_status != "disabled"
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO yara_definitions
                (rule_name, rule_content, source, rationale, version, review_status, severity, enabled, added_at, family)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_name) DO UPDATE SET
                    rule_content = excluded.rule_content,
                    source = excluded.source,
                    rationale = excluded.rationale,
                    version = excluded.version,
                    review_status = excluded.review_status,
                    severity = excluded.severity,
                    enabled = excluded.enabled,
                    family = excluded.family
                """,
                (
                    rule_name,
                    rule_content,
                    source,
                    rationale,
                    version,
                    review_status,
                    severity,
                    1 if is_enabled else 0,
                    now,
                    resolved_family,
                ),
            )
            conn.commit()
        return YaraRuleDefinition(
            rule_name=rule_name,
            rule_content=rule_content,
            source=source,
            rationale=rationale,
            version=version,
            review_status=review_status,
            severity=severity,
            enabled=is_enabled,
            family=resolved_family,
        )

    def get_yara_rules(self, only_enabled: bool = True) -> list[YaraRuleDefinition]:
        query = (
            "SELECT rule_name, rule_content, source, rationale, version, review_status, severity, enabled, family "
            "FROM yara_definitions"
        )
        if only_enabled:
            query += " WHERE enabled = 1 AND review_status != 'disabled'"
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query).fetchall()
        return [
            YaraRuleDefinition(
                rule_name=r["rule_name"],
                rule_content=r["rule_content"],
                source=r["source"],
                rationale=r["rationale"],
                version=r["version"],
                review_status=r["review_status"],
                severity=r["severity"],
                enabled=bool(r["enabled"]),
                family=str(r["family"] or "generic"),
            )
            for r in rows
        ]

    def indicator_kinds(self) -> list[str]:
        """Return all contextual indicator kinds present in the store."""
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT DISTINCT kind FROM contextual_indicators ORDER BY kind"
            ).fetchall()
        return [str(r["kind"]) for r in rows]

    def get_indicators(self, kind: str) -> list[str]:
        with self._lock:
            cached = self._indicator_cache.get(kind)
            if cached is not None:
                return list(cached)
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT value FROM contextual_indicators WHERE kind = ?", (kind,)
            ).fetchall()
        values = tuple(str(r["value"]) for r in rows)
        with self._lock:
            self._indicator_cache[kind] = values
        return list(values)

    def import_json_baseline(self, json_path: Path) -> None:
        """Atomically import a validated JSON definition set without partial state."""
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise DefinitionError(f"Failed to read definitions JSON {json_path}: {exc}") from exc

        version = str(data.get("version", "1.0.0"))
        now = datetime.now(timezone.utc).isoformat()

        validated_hashes = [
            validate_definition_entry(entry)
            for entry in data.get("verified_definitions", [])
        ]

        # Legacy baseline sections that carry hash IOCs without full provenance.
        # Synthesize minimal provenance so they land in the authoritative store
        # instead of being silently dropped (legacy/runtime drift fix).
        baseline_source = "Sentinel Baseline"
        baseline_version = version

        def _baseline_hash_entry(raw_hash: Any, category: str) -> Optional[dict[str, Any]]:
            digest = str(raw_hash).strip().lower()
            if len(digest) != 64:
                return None
            try:
                return validate_definition_entry(
                    {
                        "sha256": digest,
                        "category": category or "malware",
                        "family": category or "malware",
                        "source": baseline_source,
                        "identifier": digest[:16],
                        "version": baseline_version,
                        "review_status": "verified",
                        "confidence": "medium",
                    }
                )
            except ValidationError:
                return None

        for raw_hash in data.get("hash_blacklist", []) or []:
            entry = _baseline_hash_entry(raw_hash, "blacklist")
            if entry is not None:
                validated_hashes.append(entry)

        known_hashes = data.get("known_malware_hashes", {}) or {}
        if isinstance(known_hashes, dict):
            for category, hashes in known_hashes.items():
                for raw_hash in hashes or []:
                    entry = _baseline_hash_entry(raw_hash, str(category))
                    if entry is not None:
                        validated_hashes.append(entry)

        parsed_yara: list[tuple[str, str, str, str, str, str, str, int, str]] = []
        for idx, rule_content in enumerate(data.get("yara_rules", [])):
            rule_text = str(rule_content)
            rule_name = f"builtin_rule_{idx}"
            meta = parse_yara_metadata(rule_text)
            for line in rule_text.splitlines():
                stripped = line.strip()
                if stripped.startswith("rule "):
                    rule_name = stripped.split()[1].rstrip("{").strip()
                    break
            severity = meta.get("severity", "suspicious").lower()
            if severity not in ("test_artifact", "malicious", "high", "suspicious"):
                severity = "suspicious"
            source = meta.get("source") or "Sentinel Builtin"
            rationale = meta.get("rationale") or f"Validated builtin rule {rule_name}"
            family = meta.get("family") or rule_name
            validate_yara_rule(rule_name, rule_text, require_provenance=bool(meta.get("source") and meta.get("rationale")))
            if "eicar" in rule_name.lower():
                severity = "test_artifact"
            parsed_yara.append(
                (
                    rule_name,
                    rule_text,
                    source,
                    rationale,
                    version,
                    "verified",
                    severity,
                    1,
                    family,
                )
            )

        with self._lock, closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                # Baseline import is authoritative: previously imported rows are
                # replaced wholesale so removed or updated indicators cannot
                # linger as legacy/runtime drift.
                conn.execute("DELETE FROM sha256_definitions")
                conn.execute("DELETE FROM yara_definitions")
                conn.execute("DELETE FROM contextual_indicators")
                conn.execute(
                    """
                    INSERT INTO engine_metadata (id, version, updated_at)
                    VALUES (1, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET version = excluded.version, updated_at = excluded.updated_at
                    """,
                    (version, now),
                )
                for h in validated_hashes:
                    conn.execute(
                        """
                        INSERT INTO sha256_definitions
                        (sha256, category, family, source, identifier, version, added_at, review_status, enabled)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(sha256) DO UPDATE SET
                            category = excluded.category,
                            family = excluded.family,
                            source = excluded.source,
                            identifier = excluded.identifier,
                            version = excluded.version,
                            added_at = excluded.added_at,
                            review_status = excluded.review_status,
                            enabled = excluded.enabled
                        """,
                        (
                            h["sha256"],
                            h["category"],
                            h["family"],
                            h["source"],
                            h["identifier"],
                            h["version"],
                            h["added_at"] or now,
                            h["review_status"],
                            0 if h["review_status"] == "disabled" else 1,
                        ),
                    )
                for y in parsed_yara:
                    conn.execute(
                        """
                        INSERT INTO yara_definitions
                        (rule_name, rule_content, source, rationale, version, review_status, severity, enabled, family, added_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(rule_name) DO UPDATE SET
                            rule_content = excluded.rule_content,
                            source = excluded.source,
                            rationale = excluded.rationale,
                            version = excluded.version,
                            review_status = excluded.review_status,
                            severity = excluded.severity,
                            enabled = excluded.enabled,
                            family = excluded.family
                        """,
                        (*y, now),
                    )

                for kind_key in (
                    "suspicious_extensions",
                    "double_extension_patterns",
                    "heuristic_folders",
                    "heuristic_extensions",
                ):
                    for val in data.get(kind_key, []):
                        conn.execute(
                            "INSERT OR IGNORE INTO contextual_indicators (kind, value, description) VALUES (?, ?, ?)",
                            (kind_key, str(val), kind_key),
                        )

                # Behavioral signature lists (process names, registry keys,
                # network ports, ...) map 1:1 onto indicator kinds.
                behavioral = data.get("behavioral_signatures", {}) or {}
                if isinstance(behavioral, dict):
                    for sig_type, values in behavioral.items():
                        if not isinstance(values, (list, tuple)):
                            continue
                        for val in values:
                            conn.execute(
                                "INSERT OR IGNORE INTO contextual_indicators (kind, value, description) VALUES (?, ?, ?)",
                                (str(sig_type), str(val), str(sig_type)),
                            )

                # File-type scan priorities: kind encodes the tier so the legacy
                # compatibility store can rebuild its priority table on sync.
                file_prios = data.get("file_type_priorities", {}) or {}
                if isinstance(file_prios, dict):
                    for tier, exts in file_prios.items():
                        if not isinstance(exts, (list, tuple)):
                            continue
                        for ext in exts:
                            conn.execute(
                                "INSERT OR IGNORE INTO contextual_indicators (kind, value, description) VALUES (?, ?, ?)",
                                (
                                    f"file_type_priorities:{tier}",
                                    str(ext).lower(),
                                    str(tier),
                                ),
                            )
                conn.commit()
                self.clear_caches()
            except Exception as exc:
                conn.rollback()
                if isinstance(exc, ValidationError):
                    raise
                raise DefinitionError(f"Atomic definition import failed: {exc}") from exc

    def sync_from_json_baseline(self, json_path: Path, *, force: bool = False) -> bool:
        """
        Upgrade the store from a bundled JSON baseline if its version is newer (or force=True).
        Returns True if definitions were imported, False if already at or above seed version.
        """
        if not json_path.exists():
            return False
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise DefinitionError(f"Failed to read definitions JSON {json_path}: {exc}") from exc

        seed_version = str(data.get("version", "1.0.0"))
        current_version = self.version
        if not force and not self.is_empty():
            if parse_version(seed_version) <= parse_version(current_version):
                return False

        self.import_json_baseline(json_path)
        self.record_update_event(
            current_version,
            seed_version,
            "baseline_sync",
            str(json_path),
            f"Synchronized baseline definitions ({current_version} -> {seed_version})",
        )
        return True

    def record_update_event(
        self, from_version: str, to_version: str, status: str, source: str, details: str = ""
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO update_history (from_version, to_version, status, source, details, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (from_version, to_version, status, source, details, now),
            )
            conn.commit()

    def get_update_history(self, limit: int = 20) -> list[dict[str, str]]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT from_version, to_version, status, source, details, recorded_at
                FROM update_history ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def summary(self) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as conn:
            sha_count = conn.execute(
                "SELECT COUNT(*) FROM sha256_definitions WHERE enabled = 1"
            ).fetchone()[0]
            yara_count = conn.execute(
                "SELECT COUNT(*) FROM yara_definitions WHERE enabled = 1"
            ).fetchone()[0]
            ind_count = conn.execute(
                "SELECT COUNT(*) FROM contextual_indicators"
            ).fetchone()[0]
        return {
            "version": self.version,
            "last_updated": self.last_updated,
            "sha256_count": int(sha_count),
            "yara_count": int(yara_count),
            "contextual_count": int(ind_count),
        }
