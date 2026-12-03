"""Authoritative versioned SQLite threat definition store with provenance, lifecycle, and audit controls."""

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
    validate_iso_timestamp,
    validate_sha256,
    validate_yara_rule,
)


def _is_expired_iso(expires_at: Optional[str], *, now: Optional[datetime] = None) -> bool:
    if not expires_at:
        return False
    try:
        exp_dt = datetime.fromisoformat(str(expires_at).strip().replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        check_now = now or datetime.now(timezone.utc)
        return check_now > exp_dt
    except ValueError:
        # Malformed expiration metadata must not bypass expiration policy; treat as invalid/expired
        return True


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
    definition_id: str = ""
    confidence: str = "high"
    validation_tier: str = "upstream_feed"
    expires_at: str = ""
    revoked: bool = False
    superseded_by: str = ""
    reference: str = ""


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
    definition_id: str = ""
    validation_tier: str = "upstream_feed"
    expires_at: str = ""
    revoked: bool = False
    superseded_by: str = ""


class DefinitionStore:
    """Thread-safe, validated authoritative definition repository stored in SQLite."""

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
                    enabled INTEGER NOT NULL DEFAULT 1,
                    definition_id TEXT NOT NULL DEFAULT '',
                    confidence TEXT NOT NULL DEFAULT 'high',
                    validation_tier TEXT NOT NULL DEFAULT 'upstream_feed',
                    expires_at TEXT NOT NULL DEFAULT '',
                    revoked INTEGER NOT NULL DEFAULT 0,
                    superseded_by TEXT NOT NULL DEFAULT '',
                    reference TEXT NOT NULL DEFAULT ''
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
                    family TEXT NOT NULL DEFAULT 'generic',
                    definition_id TEXT NOT NULL DEFAULT '',
                    validation_tier TEXT NOT NULL DEFAULT 'upstream_feed',
                    expires_at TEXT NOT NULL DEFAULT '',
                    revoked INTEGER NOT NULL DEFAULT 0,
                    superseded_by TEXT NOT NULL DEFAULT ''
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
                CREATE TABLE IF NOT EXISTS revoked_keys (
                    key_id TEXT PRIMARY KEY,
                    reason TEXT NOT NULL DEFAULT '',
                    revoked_at TEXT NOT NULL
                );
                """
            )
            sha_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(sha256_definitions)").fetchall()
            }
            for col_name, col_def in (
                ("definition_id", "TEXT NOT NULL DEFAULT ''"),
                ("confidence", "TEXT NOT NULL DEFAULT 'high'"),
                ("validation_tier", "TEXT NOT NULL DEFAULT 'upstream_feed'"),
                ("expires_at", "TEXT NOT NULL DEFAULT ''"),
                ("revoked", "INTEGER NOT NULL DEFAULT 0"),
                ("superseded_by", "TEXT NOT NULL DEFAULT ''"),
                ("reference", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in sha_cols:
                    conn.execute(f"ALTER TABLE sha256_definitions ADD COLUMN {col_name} {col_def}")

            yara_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(yara_definitions)").fetchall()
            }
            for col_name, col_def in (
                ("family", "TEXT NOT NULL DEFAULT 'generic'"),
                ("definition_id", "TEXT NOT NULL DEFAULT ''"),
                ("validation_tier", "TEXT NOT NULL DEFAULT 'upstream_feed'"),
                ("expires_at", "TEXT NOT NULL DEFAULT ''"),
                ("revoked", "INTEGER NOT NULL DEFAULT 0"),
                ("superseded_by", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in yara_cols:
                    conn.execute(f"ALTER TABLE yara_definitions ADD COLUMN {col_name} {col_def}")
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
        added_at = validated["added_at"] or datetime.now(timezone.utc).isoformat()
        is_revoked = bool(validated["revoked"] or validated["review_status"] == "revoked")
        enabled = 0 if (validated["review_status"] in ("disabled", "revoked") or is_revoked) else 1
        record = HashDefinition(
            sha256=validated["sha256"],
            category=validated["category"],
            family=validated["family"],
            source=validated["source"],
            identifier=validated["identifier"],
            version=validated["version"],
            added_at=added_at,
            review_status=validated["review_status"],
            definition_id=validated["definition_id"],
            confidence=validated["confidence"],
            validation_tier=validated["validation_tier"],
            expires_at=validated["expires_at"],
            revoked=is_revoked,
            superseded_by=validated["superseded_by"],
            reference=validated["reference"],
        )

        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO sha256_definitions (
                    sha256, category, family, source, identifier, version, added_at,
                    review_status, enabled, definition_id, confidence, validation_tier,
                    expires_at, revoked, superseded_by, reference
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    category = excluded.category,
                    family = excluded.family,
                    source = excluded.source,
                    identifier = excluded.identifier,
                    version = excluded.version,
                    added_at = excluded.added_at,
                    review_status = excluded.review_status,
                    enabled = excluded.enabled,
                    definition_id = excluded.definition_id,
                    confidence = excluded.confidence,
                    validation_tier = excluded.validation_tier,
                    expires_at = excluded.expires_at,
                    revoked = excluded.revoked,
                    superseded_by = excluded.superseded_by,
                    reference = excluded.reference
                """,
                (
                    record.sha256,
                    record.category,
                    record.family,
                    record.source,
                    record.identifier,
                    record.version,
                    record.added_at,
                    record.review_status,
                    enabled,
                    record.definition_id,
                    record.confidence,
                    record.validation_tier,
                    record.expires_at,
                    1 if is_revoked else 0,
                    record.superseded_by,
                    record.reference,
                ),
            )
            conn.commit()
            if self._sha_cache_loaded:
                inactive = enabled == 0 or _is_expired_iso(record.expires_at)
                self._sha_cache[record.sha256] = None if inactive else record
            else:
                self._sha_cache.pop(record.sha256, None)
        return record

    def _row_to_hash_def(self, r: sqlite3.Row) -> HashDefinition:
        return HashDefinition(
            sha256=r["sha256"],
            category=r["category"],
            family=r["family"],
            source=r["source"],
            identifier=r["identifier"],
            version=r["version"],
            added_at=r["added_at"],
            review_status=r["review_status"],
            definition_id=str(r["definition_id"] or f"sha256:{str(r['sha256'])[:16]}"),
            confidence=str(r["confidence"] or "high"),
            validation_tier=str(r["validation_tier"] or "upstream_feed"),
            expires_at=str(r["expires_at"] or ""),
            revoked=bool(r["revoked"]) or str(r["review_status"]) == "revoked",
            superseded_by=str(r["superseded_by"] or ""),
            reference=str(r["reference"] or ""),
        )

    def lookup_sha256(
        self, sha256_hex: str, *, now: Optional[datetime] = None
    ) -> Optional[HashDefinition]:
        normalized = sha256_hex.strip().lower()
        if len(normalized) != 64:
            return None
        from sentinel.engine.intelligence.validator import DISALLOWED_TRIVIAL_SHA256

        if normalized in DISALLOWED_TRIVIAL_SHA256:
            return None

        with self._lock:
            if not self._sha_cache_loaded:
                with closing(self._connect()) as conn:
                    rows = conn.execute(
                        """
                        SELECT sha256, category, family, source, identifier, version, added_at,
                               review_status, definition_id, confidence, validation_tier,
                               expires_at, revoked, superseded_by, reference
                        FROM sha256_definitions
                        WHERE enabled = 1 AND revoked = 0 AND review_status NOT IN ('disabled', 'revoked')
                        """
                    ).fetchall()
                self._sha_cache = {
                    str(row["sha256"]): self._row_to_hash_def(row)
                    for row in rows
                }
                self._sha_cache_loaded = True
            hit = self._sha_cache.get(normalized)
            if hit is None:
                return None
            if hit.revoked or _is_expired_iso(hit.expires_at, now=now):
                return None
            return hit

    def get_sha256_definitions(
        self, only_enabled: bool = True, *, include_expired: bool = False, now: Optional[datetime] = None
    ) -> list[HashDefinition]:
        query = (
            "SELECT sha256, category, family, source, identifier, version, added_at, "
            "review_status, definition_id, confidence, validation_tier, expires_at, revoked, superseded_by, reference "
            "FROM sha256_definitions"
        )
        if only_enabled:
            query += " WHERE enabled = 1 AND revoked = 0 AND review_status NOT IN ('disabled', 'revoked')"
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query).fetchall()
        items = [self._row_to_hash_def(r) for r in rows]
        if only_enabled and not include_expired:
            items = [i for i in items if not _is_expired_iso(i.expires_at, now=now)]
        return items

    def revoke_sha256(
        self, sha256_hex: str, *, reason: str = "", superseded_by: str = ""
    ) -> bool:
        normalized = validate_sha256(sha256_hex)
        with self._lock, closing(self._connect()) as conn:
            cur = conn.execute(
                """
                UPDATE sha256_definitions
                SET revoked = 1, enabled = 0, review_status = 'revoked', superseded_by = ?
                WHERE sha256 = ?
                """,
                (superseded_by.strip(), normalized),
            )
            conn.commit()
            changed = cur.rowcount > 0
        self.clear_caches()
        if changed:
            self.record_update_event(
                self.version,
                self.version,
                "revoked_sha256",
                normalized[:16],
                reason or f"Revoked SHA-256 indicator {normalized[:16]}",
            )
        return changed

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
        validation_tier: str = "upstream_feed",
        expires_at: str = "",
        superseded_by: str = "",
    ) -> YaraRuleDefinition:
        validate_yara_rule(rule_name, rule_content)
        expires_clean = validate_iso_timestamp(expires_at, field_name="expires_at")
        parsed_meta = parse_yara_metadata(rule_content)
        resolved_family = (family or parsed_meta.get("family") or rule_name).strip() or "generic"
        now = datetime.now(timezone.utc).isoformat()
        is_revoked = review_status == "revoked"
        is_enabled = enabled and review_status not in ("disabled", "revoked")
        def_id = f"yara:{rule_name}"
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO yara_definitions (
                    rule_name, rule_content, source, rationale, version, review_status,
                    severity, enabled, added_at, family, definition_id, validation_tier,
                    expires_at, revoked, superseded_by
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_name) DO UPDATE SET
                    rule_content = excluded.rule_content,
                    source = excluded.source,
                    rationale = excluded.rationale,
                    version = excluded.version,
                    review_status = excluded.review_status,
                    severity = excluded.severity,
                    enabled = excluded.enabled,
                    family = excluded.family,
                    definition_id = excluded.definition_id,
                    validation_tier = excluded.validation_tier,
                    expires_at = excluded.expires_at,
                    revoked = excluded.revoked,
                    superseded_by = excluded.superseded_by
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
                    def_id,
                    validation_tier,
                    expires_clean,
                    1 if is_revoked else 0,
                    superseded_by,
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
            definition_id=def_id,
            validation_tier=validation_tier,
            expires_at=expires_clean,
            revoked=is_revoked,
            superseded_by=superseded_by,
        )

    def get_yara_rules(
        self, only_enabled: bool = True, *, include_expired: bool = False, now: Optional[datetime] = None
    ) -> list[YaraRuleDefinition]:
        query = (
            "SELECT rule_name, rule_content, source, rationale, version, review_status, severity, "
            "enabled, family, definition_id, validation_tier, expires_at, revoked, superseded_by "
            "FROM yara_definitions"
        )
        if only_enabled:
            query += " WHERE enabled = 1 AND revoked = 0 AND review_status NOT IN ('disabled', 'revoked')"
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query).fetchall()
        items = [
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
                definition_id=str(r["definition_id"] or f"yara:{r['rule_name']}"),
                validation_tier=str(r["validation_tier"] or "upstream_feed"),
                expires_at=str(r["expires_at"] or ""),
                revoked=bool(r["revoked"]) or str(r["review_status"]) == "revoked",
                superseded_by=str(r["superseded_by"] or ""),
            )
            for r in rows
        ]
        if only_enabled and not include_expired:
            items = [i for i in items if not _is_expired_iso(i.expires_at, now=now)]
        return items

    def revoke_yara_rule(
        self, rule_name: str, *, reason: str = "", superseded_by: str = ""
    ) -> bool:
        with self._lock, closing(self._connect()) as conn:
            cur = conn.execute(
                """
                UPDATE yara_definitions
                SET revoked = 1, enabled = 0, review_status = 'revoked', superseded_by = ?
                WHERE rule_name = ?
                """,
                (superseded_by.strip(), rule_name.strip()),
            )
            conn.commit()
            changed = cur.rowcount > 0
        self.clear_caches()
        if changed:
            self.record_update_event(
                self.version,
                self.version,
                "revoked_yara",
                rule_name,
                reason or f"Revoked YARA rule {rule_name}",
            )
        return changed

    def revoke_key(self, key_id: str, *, reason: str = "") -> None:
        kid = str(key_id).strip()
        if not kid:
            raise ValidationError("key_id cannot be empty.")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO revoked_keys (key_id, reason, revoked_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key_id) DO UPDATE SET reason = excluded.reason, revoked_at = excluded.revoked_at
                """,
                (kid, reason, now),
            )
            conn.commit()
        self.record_update_event(
            self.version,
            self.version,
            "revoked_key",
            kid,
            reason or f"Emergency revocation recorded for key {kid}",
        )

    def is_key_revoked(self, key_id: str) -> bool:
        kid = str(key_id).strip()
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT 1 FROM revoked_keys WHERE key_id = ?", (kid,)
            ).fetchone()
        return row is not None

    def list_revoked_keys(self) -> list[dict[str, str]]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT key_id, reason, revoked_at FROM revoked_keys ORDER BY revoked_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def indicator_kinds(self) -> list[str]:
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

    def add_indicator(self, kind: str, value: str, description: str = "") -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO contextual_indicators (kind, value, description) VALUES (?, ?, ?)",
                (kind, str(value), description or kind),
            )
            conn.commit()
            self._indicator_cache.pop(kind, None)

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
                        "validation_tier": "upstream_feed",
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

        parsed_yara: list[tuple[str, str, str, str, str, str, str, int, str, str, str]] = []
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
            tier = "test_only" if "eicar" in rule_name.lower() else "locally_curated"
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
                    f"yara:{rule_name}",
                    tier,
                )
            )

        with self._lock, closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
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
                    is_revoked = 1 if (h["revoked"] or h["review_status"] == "revoked") else 0
                    enabled = 0 if (h["review_status"] in ("disabled", "revoked") or is_revoked) else 1
                    conn.execute(
                        """
                        INSERT INTO sha256_definitions (
                            sha256, category, family, source, identifier, version, added_at,
                            review_status, enabled, definition_id, confidence, validation_tier,
                            expires_at, revoked, superseded_by, reference
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(sha256) DO UPDATE SET
                            category = excluded.category,
                            family = excluded.family,
                            source = excluded.source,
                            identifier = excluded.identifier,
                            version = excluded.version,
                            added_at = excluded.added_at,
                            review_status = excluded.review_status,
                            enabled = excluded.enabled,
                            definition_id = excluded.definition_id,
                            confidence = excluded.confidence,
                            validation_tier = excluded.validation_tier,
                            expires_at = excluded.expires_at,
                            revoked = excluded.revoked,
                            superseded_by = excluded.superseded_by,
                            reference = excluded.reference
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
                            enabled,
                            h["definition_id"],
                            h["confidence"],
                            h["validation_tier"],
                            h["expires_at"],
                            is_revoked,
                            h["superseded_by"],
                            h["reference"],
                        ),
                    )
                for y in parsed_yara:
                    conn.execute(
                        """
                        INSERT INTO yara_definitions (
                            rule_name, rule_content, source, rationale, version, review_status,
                            severity, enabled, family, definition_id, validation_tier, added_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(rule_name) DO UPDATE SET
                            rule_content = excluded.rule_content,
                            source = excluded.source,
                            rationale = excluded.rationale,
                            version = excluded.version,
                            review_status = excluded.review_status,
                            severity = excluded.severity,
                            enabled = excluded.enabled,
                            family = excluded.family,
                            definition_id = excluded.definition_id,
                            validation_tier = excluded.validation_tier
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

    def migrate_legacy_signature_db(self, legacy_db_path: Path) -> dict[str, int]:
        """Safely import valid indicators and YARA rules from a legacy signatures.db into this store."""
        counts = {"hashes_imported": 0, "hashes_skipped": 0, "yara_imported": 0, "indicators_imported": 0}
        legacy_path = Path(legacy_db_path)
        if not legacy_path.exists():
            return counts

        with closing(sqlite3.connect(str(legacy_path), timeout=15.0)) as conn:
            conn.row_factory = sqlite3.Row
            tables = {
                row["name"]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "hash_blacklist" in tables:
                for row in conn.execute("SELECT hash, category, added_at FROM hash_blacklist"):
                    try:
                        self.add_sha256_definition(
                            {
                                "sha256": str(row["hash"]),
                                "category": str(row["category"] or "blacklist"),
                                "family": str(row["category"] or "blacklist"),
                                "source": "Legacy SignatureDB Migration",
                                "version": self.version,
                                "review_status": "verified",
                                "validation_tier": "locally_curated",
                            }
                        )
                        counts["hashes_imported"] += 1
                    except ValidationError:
                        counts["hashes_skipped"] += 1

            if "known_malware_hashes" in tables:
                for row in conn.execute("SELECT hash, category FROM known_malware_hashes"):
                    try:
                        self.add_sha256_definition(
                            {
                                "sha256": str(row["hash"]),
                                "category": str(row["category"] or "malware"),
                                "family": str(row["category"] or "malware"),
                                "source": "Legacy SignatureDB Migration",
                                "version": self.version,
                                "review_status": "verified",
                                "validation_tier": "locally_curated",
                            }
                        )
                        counts["hashes_imported"] += 1
                    except ValidationError:
                        counts["hashes_skipped"] += 1

            if "yara_rules" in tables:
                for row in conn.execute("SELECT rule_name, rule_content, enabled FROM yara_rules"):
                    try:
                        self.add_yara_rule(
                            str(row["rule_name"]),
                            str(row["rule_content"]),
                            source="Legacy SignatureDB Migration",
                            rationale="Migrated legacy local YARA rule",
                            version=self.version,
                            enabled=bool(row["enabled"]),
                            validation_tier="locally_curated",
                        )
                        counts["yara_imported"] += 1
                    except ValidationError:
                        pass

            ind_queries = (
                ("suspicious_extensions", "SELECT extension FROM suspicious_extensions", "suspicious_extensions"),
                ("double_extension_patterns", "SELECT pattern FROM double_extension_patterns", "double_extension_patterns"),
                ("heuristic_folders", "SELECT folder_path FROM heuristic_folders", "heuristic_folders"),
                ("heuristic_extensions", "SELECT extension FROM heuristic_extensions", "heuristic_extensions"),
            )
            for table_name, query, kind_name in ind_queries:
                if table_name in tables:
                    for row in conn.execute(query):
                        self.add_indicator(kind_name, str(row[0]), kind_name)
                        counts["indicators_imported"] += 1

            if "behavioral_signatures" in tables:
                for row in conn.execute("SELECT type, value, description FROM behavioral_signatures"):
                    self.add_indicator(
                        str(row["type"]),
                        str(row["value"]),
                        str(row["description"] or row["type"]),
                    )
                    counts["indicators_imported"] += 1

        self.clear_caches()
        return counts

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
                "SELECT COUNT(*) FROM sha256_definitions WHERE enabled = 1 AND revoked = 0"
            ).fetchone()[0]
            yara_count = conn.execute(
                "SELECT COUNT(*) FROM yara_definitions WHERE enabled = 1 AND revoked = 0"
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

    def health_report(
        self, *, max_age_days: int = 30, now: Optional[datetime] = None
    ) -> dict[str, Any]:
        """Report feed freshness, active counts, and revoked keys without hiding staleness."""
        check_now = now or datetime.now(timezone.utc)
        last_up = self.last_updated
        age_days: Optional[float] = None
        freshness = "empty"
        if not self.is_empty():
            if not last_up:
                freshness = "stale"
            else:
                try:
                    dt = datetime.fromisoformat(last_up.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age_days = round(max(0.0, (check_now - dt).total_seconds() / 86400.0), 2)
                    freshness = "fresh" if age_days <= float(max_age_days) else "stale"
                except ValueError:
                    freshness = "stale"

        summary = self.summary()
        return {
            **summary,
            "freshness": freshness,
            "age_days": age_days,
            "max_age_days": max_age_days,
            "revoked_keys_count": len(self.list_revoked_keys()),
        }

    def quality_audit(self, *, now: Optional[datetime] = None) -> dict[str, Any]:
        """Inspect all stored indicators and rules for provenance, expiry, revocation, and anomalies."""
        check_now = now or datetime.now(timezone.utc)
        all_hashes = self.get_sha256_definitions(only_enabled=False, include_expired=True)
        all_yara = self.get_yara_rules(only_enabled=False, include_expired=True)

        by_source: dict[str, int] = {}
        by_family: dict[str, int] = {}
        by_confidence: dict[str, int] = {}
        by_review_status: dict[str, int] = {}
        by_validation_tier: dict[str, int] = {}

        expired_count = 0
        revoked_count = 0
        invalid_timestamps = 0
        untrusted_source_count = 0
        malformed_hashes = 0
        family_buckets: dict[str, set[str]] = {}

        for item in all_hashes:
            by_source[item.source] = by_source.get(item.source, 0) + 1
            by_family[item.family] = by_family.get(item.family, 0) + 1
            by_confidence[item.confidence] = by_confidence.get(item.confidence, 0) + 1
            by_review_status[item.review_status] = by_review_status.get(item.review_status, 0) + 1
            by_validation_tier[item.validation_tier] = by_validation_tier.get(item.validation_tier, 0) + 1

            family_buckets.setdefault(item.sha256, set()).add(item.category.lower())
            if not item.source.strip():
                untrusted_source_count += 1
            if item.revoked or item.review_status == "revoked":
                revoked_count += 1
            if item.expires_at:
                try:
                    datetime.fromisoformat(item.expires_at.replace("Z", "+00:00"))
                    if _is_expired_iso(item.expires_at, now=check_now):
                        expired_count += 1
                except ValueError:
                    invalid_timestamps += 1
            try:
                validate_sha256(item.sha256)
            except ValidationError:
                malformed_hashes += 1

        invalid_yara: list[str] = []
        for rule in all_yara:
            by_source[rule.source] = by_source.get(rule.source, 0) + 1
            by_review_status[rule.review_status] = by_review_status.get(rule.review_status, 0) + 1
            by_validation_tier[rule.validation_tier] = by_validation_tier.get(rule.validation_tier, 0) + 1
            if rule.revoked or rule.review_status == "revoked":
                revoked_count += 1
            if rule.expires_at:
                try:
                    datetime.fromisoformat(rule.expires_at.replace("Z", "+00:00"))
                    if _is_expired_iso(rule.expires_at, now=check_now):
                        expired_count += 1
                except ValueError:
                    invalid_timestamps += 1
            try:
                validate_yara_rule(rule.rule_name, rule.rule_content)
            except ValidationError:
                invalid_yara.append(rule.rule_name)

        contradictory = sum(1 for cats in family_buckets.values() if len(cats) > 1)
        return {
            "total_hashes": len(all_hashes),
            "total_yara_rules": len(all_yara),
            "expired_count": expired_count,
            "revoked_count": revoked_count,
            "invalid_timestamps": invalid_timestamps,
            "malformed_hashes": malformed_hashes,
            "untrusted_source_count": untrusted_source_count,
            "contradictory_classifications": contradictory,
            "invalid_yara_rules": invalid_yara,
            "by_source": by_source,
            "by_family": by_family,
            "by_confidence": by_confidence,
            "by_review_status": by_review_status,
            "by_validation_tier": by_validation_tier,
        }
