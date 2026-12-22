"""SQLite-based signature database for virus definitions."""

from __future__ import annotations

import logging
import sqlite3
import threading
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Optional

from sentinel.engine.intelligence.definitions import (
    DefinitionStore,
    load_cached_baseline_json,
)
from sentinel.engine.intelligence.validator import parse_version
from sentinel.utils.paths import app_data_dir, signatures_path

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    yara = None
    YARA_AVAILABLE = False

logger = logging.getLogger("sentinel.core.signature_db")

_CLEAR_SIGNATURE_SQL = (
    "DELETE FROM db_version",
    "DELETE FROM hash_blacklist",
    "DELETE FROM suspicious_extensions",
    "DELETE FROM double_extension_patterns",
    "DELETE FROM heuristic_folders",
    "DELETE FROM heuristic_extensions",
    "DELETE FROM yara_rules",
    "DELETE FROM file_type_priorities",
    "DELETE FROM known_malware_hashes",
    "DELETE FROM behavioral_signatures",
)


class SignatureDatabase:
    """Compatibility view over SQLite signature tables synchronized with DefinitionStore."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        auto_seed: bool = True,
        definition_store: Optional[DefinitionStore] = None,
    ):
        self._is_default_db = db_path is None
        self.db_path = db_path or app_data_dir() / "signatures.db"
        if definition_store is None and self._is_default_db:
            auth_db = app_data_dir() / "definitions.db"
            if auth_db.is_file():
                try:
                    definition_store = DefinitionStore(auth_db)
                except Exception:
                    logger.debug("Failed to attach default DefinitionStore at %s", auth_db, exc_info=True)
        self.definition_store = definition_store
        self._yara_rules: Optional["yara.Rules"] = None
        self._yara_compile_errors: list[str] = []
        self._yara_rules_loaded = False
        self._yara_store_token: Optional[str] = None
        self._yara_lock = threading.RLock()
        self._hash_category_cache: Optional[dict[str, str]] = None
        self._hash_store_token: Optional[str] = None
        self._connection: Optional[sqlite3.Connection] = None
        self._initialize_db(auto_seed=auto_seed and self.definition_store is None)

    @property
    def is_read_through(self) -> bool:
        """True when reads are backed directly by an authoritative DefinitionStore."""
        return self.definition_store is not None

    @property
    def source_of_truth(self) -> str:
        """Return 'definition_store' when read-through or 'legacy_sqlite' otherwise."""
        return "definition_store" if self.definition_store is not None else "legacy_sqlite"

    def _store_token(self) -> Optional[str]:
        store = self.definition_store
        if store is None:
            return None
        try:
            ver = store.version
            digest = getattr(store, "content_digest", None)
            if callable(digest):
                return f"{ver}:{digest()}"
            if hasattr(store, "db_path") and Path(store.db_path).exists():
                st = Path(store.db_path).stat()
                return f"{ver}:{st.st_mtime_ns}:{st.st_size}"
            return str(ver)
        except Exception:
            return None

    def _get_connection(self) -> sqlite3.Connection:
        """Get database connection (thread-safe)."""
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize_db(self, auto_seed: bool = True) -> None:
        """Initialize database schema and seed default definitions if empty."""
        with closing(self._get_connection()) as conn:
            cursor = conn.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS db_version (
                    id INTEGER PRIMARY KEY,
                    version TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS hash_blacklist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hash TEXT NOT NULL UNIQUE,
                    category TEXT,
                    added_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS suspicious_extensions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    extension TEXT NOT NULL UNIQUE,
                    description TEXT
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS double_extension_patterns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern TEXT NOT NULL UNIQUE
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS heuristic_folders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    folder_path TEXT NOT NULL UNIQUE
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS heuristic_extensions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    extension TEXT NOT NULL UNIQUE
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS yara_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_name TEXT NOT NULL UNIQUE,
                    rule_content TEXT NOT NULL,
                    enabled INTEGER DEFAULT 1,
                    added_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS file_type_priorities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    extension TEXT NOT NULL UNIQUE,
                    priority TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS known_malware_hashes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hash TEXT NOT NULL,
                    category TEXT NOT NULL,
                    added_at TEXT NOT NULL,
                    UNIQUE(hash, category)
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS behavioral_signatures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    description TEXT,
                    UNIQUE(type, value)
                )
            """)

            conn.commit()

            cursor.execute("SELECT COUNT(*) FROM db_version")
            is_empty = cursor.fetchone()[0] == 0

        seed_file = signatures_path()
        should_upgrade = False
        if auto_seed and not is_empty and self._is_default_db and seed_file.exists():
            try:
                seed_ver = str(load_cached_baseline_json(seed_file).get("version", "1.0.0"))
                should_upgrade = parse_version(seed_ver) > parse_version(self.version)
            except Exception:
                should_upgrade = False

        if auto_seed and seed_file.exists() and (is_empty or should_upgrade):
            self.import_from_json(seed_file)

    def _invalidate_hash_cache(self) -> None:
        self._hash_category_cache = None
        self._hash_store_token = None

    @property
    def hash_categories(self) -> dict[str, str]:
        """Flat hash -> category map (reads through DefinitionStore when attached)."""
        token = self._store_token()
        if self._hash_category_cache is not None and (
            self.definition_store is None or self._hash_store_token == token
        ):
            return self._hash_category_cache
        mapping: dict[str, str] = {}
        if self.definition_store is not None:
            for item in self.definition_store.get_sha256_definitions(only_enabled=True):
                if item.category != "test_artifact":
                    mapping[item.sha256.lower()] = str(item.category)
        if self.definition_store is None:
            with closing(self._get_connection()) as conn:
                for row in conn.execute("SELECT hash, category FROM hash_blacklist"):
                    mapping.setdefault(str(row["hash"]).lower(), "blacklist")
                for row in conn.execute("SELECT hash, category FROM known_malware_hashes"):
                    mapping.setdefault(str(row["hash"]).lower(), str(row["category"]))
        self._hash_category_cache = mapping
        self._hash_store_token = token
        return mapping

    def _clear_signature_tables(self) -> None:
        """Remove all seeded signature rows before a clean baseline import."""
        self._invalidate_hash_cache()
        with closing(self._get_connection()) as conn:
            for stmt in _CLEAR_SIGNATURE_SQL:
                conn.execute(stmt)
            conn.commit()

    def _mark_yara_rules_dirty(self) -> None:
        """Invalidate compiled YARA rules until the next scan needs them."""
        with self._yara_lock:
            self._yara_rules = None
            self._yara_rules_loaded = False
            self._yara_compile_errors = []

    def _load_yara_rules(self, prune_invalid: bool = False) -> None:
        """Load and validate YARA rules individually so one broken rule cannot crash the rest."""
        self._yara_compile_errors = []
        if not YARA_AVAILABLE or yara is None:
            return

        if self.definition_store is not None:
            store_rules = self.definition_store.get_yara_rules(only_enabled=True)
            rules_data = [
                {"rule_name": r.rule_name, "rule_content": r.rule_content}
                for r in store_rules
            ]
        else:
            with closing(self._get_connection()) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT rule_name, rule_content FROM yara_rules WHERE enabled = 1"
                )
                rules_data = cursor.fetchall()

        if not rules_data:
            self._yara_rules = None
            return

        rule_sources = {row["rule_name"]: row["rule_content"] for row in rules_data}
        try:
            self._yara_rules = yara.compile(sources=rule_sources)
            return
        except Exception:
            pass

        valid_rules: dict[str, str] = {}
        invalid_names: list[str] = []
        for row in rules_data:
            name = row["rule_name"]
            content = row["rule_content"]
            try:
                yara.compile(sources={name: content})
                valid_rules[name] = content
            except Exception as exc:
                if prune_invalid:
                    invalid_names.append(name)
                    logger.warning("Removing invalid YARA rule %s from signature database: %s", name, exc)
                else:
                    msg = f"YARA compile error in rule {name}: {exc}"
                    logger.warning(msg)
                    self._yara_compile_errors.append(msg)

        if invalid_names:
            with closing(self._get_connection()) as conn:
                conn.executemany(
                    "DELETE FROM yara_rules WHERE rule_name = ?",
                    [(name,) for name in invalid_names],
                )
                conn.commit()

        if valid_rules:
            try:
                self._yara_rules = yara.compile(sources=valid_rules)
            except Exception as exc:
                logger.warning("Combined YARA rule compilation failed: %s", exc)
                self._yara_compile_errors.append(str(exc))
                self._yara_rules = None
        else:
            self._yara_rules = None

    def close(self) -> None:
        """Close persistent database handle if held."""
        if self._connection:
            self._connection.close()
            self._connection = None

    @property
    def version(self) -> str:
        """Get database version (reads through DefinitionStore when attached)."""
        if self.definition_store is not None:
            return self.definition_store.version
        with closing(self._get_connection()) as conn:
            row = conn.execute(
                "SELECT version FROM db_version ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return row["version"] if row else "1.0.0"

    def set_version(self, version: str) -> None:
        """Set version in the active source of truth."""
        if self.definition_store is not None:
            self.definition_store.set_version(version)
            self._invalidate_hash_cache()
            self._mark_yara_rules_dirty()
            return
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT INTO db_version (version, updated_at) VALUES (?, ?)",
                (version, datetime.now().isoformat()),
            )
            conn.commit()

    @property
    def hash_blacklist(self) -> list[str]:
        """Get hash blacklist."""
        if self.definition_store is not None:
            return [
                item.sha256
                for item in self.definition_store.get_sha256_definitions(only_enabled=True)
                if item.category == "blacklist"
            ]
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT hash FROM hash_blacklist").fetchall()
            return [row["hash"] for row in rows]

    def add_hash(self, hash_value: str, category: Optional[str] = None) -> None:
        """Add a hash to the active source of truth."""
        if self.definition_store is not None:
            self.definition_store.add_sha256_definition({
                "sha256": hash_value, "category": category or "blacklist",
                "family": category or "blacklist", "source": "local_api",
                "identifier": hash_value[:16], "version": self.definition_store.version,
                "review_status": "verified", "confidence": "high",
                "validation_tier": "locally_curated",
            })
            self._invalidate_hash_cache()
            return
        self._invalidate_hash_cache()
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO hash_blacklist (hash, category, added_at) VALUES (?, ?, ?)",
                (hash_value, category, datetime.now().isoformat()),
            )
            conn.commit()

    def remove_hash(self, hash_value: str) -> None:
        """Revoke a hash in the active source of truth."""
        if self.definition_store is not None:
            self.definition_store.revoke_sha256(hash_value, reason="Removed through SignatureDatabase")
            self._invalidate_hash_cache()
            return
        self._invalidate_hash_cache()
        with closing(self._get_connection()) as conn:
            conn.execute("DELETE FROM hash_blacklist WHERE hash = ?", (hash_value,))
            conn.commit()

    @property
    def suspicious_extensions(self) -> list[str]:
        """Get suspicious extensions."""
        if self.definition_store is not None:
            return self.definition_store.get_indicators("suspicious_extensions")
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT extension FROM suspicious_extensions").fetchall()
            return [row["extension"] for row in rows]

    def add_suspicious_extension(self, extension: str, description: Optional[str] = None) -> None:
        """Add suspicious extension."""
        if self.definition_store is not None:
            self.definition_store.add_indicator("suspicious_extensions", extension, description or "Suspicious extension")
            return
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO suspicious_extensions (extension, description) VALUES (?, ?)",
                (extension, description),
            )
            conn.commit()

    @property
    def double_extension_patterns(self) -> list[str]:
        """Get double extension patterns."""
        if self.definition_store is not None:
            return self.definition_store.get_indicators("double_extension_patterns")
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT pattern FROM double_extension_patterns").fetchall()
            return [row["pattern"] for row in rows]

    def add_double_extension_pattern(self, pattern: str) -> None:
        """Add double extension pattern."""
        if self.definition_store is not None:
            self.definition_store.add_indicator("double_extension_patterns", pattern, "Double extension pattern")
            return
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO double_extension_patterns (pattern) VALUES (?)",
                (pattern,),
            )
            conn.commit()

    @property
    def heuristic_folders(self) -> list[str]:
        """Get heuristic folders."""
        if self.definition_store is not None:
            return self.definition_store.get_indicators("heuristic_folders")
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT folder_path FROM heuristic_folders").fetchall()
            return [row["folder_path"] for row in rows]

    def add_heuristic_folder(self, folder_path: str) -> None:
        """Add heuristic folder."""
        if self.definition_store is not None:
            self.definition_store.add_indicator("heuristic_folders", folder_path, "Heuristic folder")
            return
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO heuristic_folders (folder_path) VALUES (?)",
                (folder_path,),
            )
            conn.commit()

    @property
    def heuristic_extensions(self) -> list[str]:
        """Get heuristic extensions."""
        if self.definition_store is not None:
            return self.definition_store.get_indicators("heuristic_extensions")
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT extension FROM heuristic_extensions").fetchall()
            return [row["extension"] for row in rows]

    def add_heuristic_extension(self, extension: str) -> None:
        """Add heuristic extension."""
        if self.definition_store is not None:
            self.definition_store.add_indicator("heuristic_extensions", extension, "Heuristic extension")
            return
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO heuristic_extensions (extension) VALUES (?)",
                (extension,),
            )
            conn.commit()

    @property
    def yara_rules(self) -> Optional["yara.Rules"]:
        """Get compiled YARA rules, compiling lazily and invalidating on DefinitionStore updates."""
        with self._yara_lock:
            token = self._store_token()
            if not self._yara_rules_loaded or (
                self.definition_store is not None and self._yara_store_token != token
            ):
                self._load_yara_rules(prune_invalid=self.definition_store is None)
                self._yara_rules_loaded = True
                self._yara_store_token = token
            return self._yara_rules

    @property
    def yara_compile_errors(self) -> list[str]:
        """Diagnostic errors from last YARA rule compile."""
        return list(self._yara_compile_errors)

    def _insert_yara_rule(self, rule_name: str, rule_content: str, enabled: bool = True) -> None:
        """Store a YARA rule row without compiling or reloading the ruleset."""
        with closing(self._get_connection()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO yara_rules (rule_name, rule_content, enabled, added_at)
                VALUES (?, ?, ?, ?)
                """,
                (rule_name, rule_content, 1 if enabled else 0, datetime.now().isoformat()),
            )
            conn.commit()

    def add_yara_rule(self, rule_name: str, rule_content: str, enabled: bool = True) -> None:
        """Add YARA rule after compile validation."""
        if self.definition_store is not None:
            self.definition_store.add_yara_rule(
                rule_name, rule_content, source="local_api",
                rationale="Added through SignatureDatabase", enabled=enabled,
                review_status="verified" if enabled else "disabled",
                validation_tier="locally_curated",
            )
            self._mark_yara_rules_dirty()
            return
        if YARA_AVAILABLE and yara is not None and enabled:
            try:
                yara.compile(sources={rule_name: rule_content})
            except Exception as exc:
                self._yara_compile_errors.append(f"{rule_name}: {exc}")
                logger.warning("Rejected invalid YARA rule %s: %s", rule_name, exc)
                return

        self._insert_yara_rule(rule_name, rule_content, enabled=enabled)
        self._mark_yara_rules_dirty()

    @property
    def file_type_priorities(self) -> dict:
        """Get file type priorities."""
        priorities: dict[str, list[str]] = {"high": [], "medium": [], "low": []}
        if self.definition_store is not None:
            for kind in self.definition_store.indicator_kinds():
                if not kind.startswith("file_type_priorities:"):
                    continue
                priority = kind.split(":", 1)[1]
                if priority in priorities:
                    priorities[priority].extend(self.definition_store.get_indicators(kind))
            return priorities
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT extension, priority FROM file_type_priorities").fetchall()
        for row in rows:
            ext = row["extension"]
            priority = row["priority"]
            if priority in priorities:
                priorities[priority].append(ext)
        return priorities

    def set_file_type_priority(self, extension: str, priority: str) -> None:
        """Set file type priority."""
        if self.definition_store is not None:
            if priority not in {"high", "medium", "low"}:
                raise ValueError(f"Unsupported file type priority: {priority}")
            for tier in ("high", "medium", "low"):
                self.definition_store.remove_indicator(f"file_type_priorities:{tier}", extension)
            self.definition_store.add_indicator(
                f"file_type_priorities:{priority}", extension, "File type priority"
            )
            return
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO file_type_priorities (extension, priority) VALUES (?, ?)",
                (extension, priority),
            )
            conn.commit()

    @property
    def known_malware_hashes(self) -> dict:
        """Get known malware hashes by category (reads through DefinitionStore when attached)."""
        hashes: dict[str, list[str]] = {}
        if self.definition_store is not None:
            for item in self.definition_store.get_sha256_definitions(only_enabled=True):
                if item.category != "test_artifact":
                    hashes.setdefault(item.category, []).append(item.sha256)
            return hashes
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT hash, category FROM known_malware_hashes").fetchall()
        for row in rows:
            category = row["category"]
            hashes.setdefault(category, []).append(row["hash"])
        return hashes

    def add_known_malware_hash(self, hash_value: str, category: str) -> None:
        """Add known malware hash."""
        if self.definition_store is not None:
            self.definition_store.add_sha256_definition({
                "sha256": hash_value, "category": category, "family": category,
                "source": "local_api", "identifier": hash_value[:16],
                "version": self.definition_store.version, "review_status": "verified",
                "confidence": "high", "validation_tier": "locally_curated",
            })
            self._invalidate_hash_cache()
            return
        self._invalidate_hash_cache()
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO known_malware_hashes (hash, category, added_at) VALUES (?, ?, ?)",
                (hash_value, category, datetime.now().isoformat()),
            )
            conn.commit()

    @property
    def behavioral_signatures(self) -> dict:
        """Get behavioral signatures."""
        signatures: dict[str, list[str]] = {
            "suspicious_process_names": [],
            "suspicious_registry_keys": [],
            "suspicious_network_ports": [],
        }
        if self.definition_store is not None:
            for kind in self.definition_store.indicator_kinds():
                if kind in self._STRUCTURAL_INDICATOR_KINDS or kind.startswith("file_type_priorities:"):
                    continue
                signatures[kind] = self.definition_store.get_indicators(kind)
            return signatures
        with closing(self._get_connection()) as conn:
            rows = conn.execute(
                "SELECT type, value, description FROM behavioral_signatures"
            ).fetchall()
        for row in rows:
            sig_type = row["type"]
            if sig_type in signatures:
                signatures[sig_type].append(row["value"])
        return signatures

    def add_behavioral_signature(
        self, sig_type: str, value: str, description: Optional[str] = None
    ) -> None:
        """Add behavioral signature."""
        val_str = str(value)
        if self.definition_store is not None:
            self.definition_store.add_indicator(sig_type, val_str, description or sig_type)
            return
        with closing(self._get_connection()) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id FROM behavioral_signatures WHERE type = ? AND value = ?",
                (sig_type, val_str),
            )
            if cursor.fetchone() is None:
                cursor.execute(
                    """
                    INSERT INTO behavioral_signatures (type, value, description)
                    VALUES (?, ?, ?)
                    """,
                    (sig_type, val_str, description),
                )
                conn.commit()

    def import_from_json(self, json_path: Path) -> None:
        """Import signatures from JSON file.

        The JSON baseline is authoritative: all seeded tables are cleared
        before import so entries removed upstream cannot persist as drift.
        """
        if not json_path.exists():
            return
        if self.definition_store is not None:
            self.definition_store.import_json_baseline(json_path)
            self._invalidate_hash_cache()
            self._mark_yara_rules_dirty()
            return

        data = load_cached_baseline_json(json_path)

        self._clear_signature_tables()
        version = data.get("version", "1.0.0")
        self.set_version(version)

        # Bulk-load the baseline in a single connection/transaction. The
        # per-row helpers each open their own connection, which is far too
        # slow for multi-thousand-entry IOC baselines.
        now = datetime.now().isoformat()
        blacklist_rows = [
            (str(h), None, now) for h in data.get("hash_blacklist", [])
        ]
        known_rows: list[tuple[str, str, str]] = []
        for entry in data.get("verified_definitions", []):
            sha256 = str(entry.get("sha256", "")).strip()
            category = str(entry.get("category", "verified")).strip()
            if sha256 and category != "test_artifact":
                known_rows.append((sha256, category, now))
        for category, hashes in (data.get("known_malware_hashes", {}) or {}).items():
            for hash_value in hashes or []:
                known_rows.append((str(hash_value), str(category), now))

        yara_rows: list[tuple[str, str, int, str]] = []
        for i, rule_content in enumerate(data.get("yara_rules", [])):
            rule_text = str(rule_content)
            rule_name = f"rule_{i}"
            for line in rule_text.splitlines():
                stripped = line.strip()
                if stripped.startswith("rule "):
                    rule_name = stripped.split()[1].rstrip("{").strip()
                    break
            yara_rows.append((rule_name, rule_text, 1, now))

        priority_rows = [
            (str(ext), str(priority))
            for priority, extensions in (data.get("file_type_priorities", {}) or {}).items()
            for ext in (extensions or [])
        ]
        behavioral_rows = [
            (str(sig_type), str(value), str(sig_type))
            for sig_type, values in (data.get("behavioral_signatures", {}) or {}).items()
            if isinstance(values, (list, tuple))
            for value in values
        ]

        with closing(self._get_connection()) as conn:
            if blacklist_rows:
                conn.executemany(
                    "INSERT OR REPLACE INTO hash_blacklist (hash, category, added_at) VALUES (?, ?, ?)",
                    blacklist_rows,
                )
            if known_rows:
                conn.executemany(
                    "INSERT OR REPLACE INTO known_malware_hashes (hash, category, added_at) VALUES (?, ?, ?)",
                    known_rows,
                )
            conn.executemany(
                "INSERT OR REPLACE INTO suspicious_extensions (extension, description) VALUES (?, NULL)",
                [(str(ext),) for ext in data.get("suspicious_extensions", [])],
            )
            conn.executemany(
                "INSERT OR REPLACE INTO double_extension_patterns (pattern) VALUES (?)",
                [(str(p),) for p in data.get("double_extension_patterns", [])],
            )
            conn.executemany(
                "INSERT OR REPLACE INTO heuristic_folders (folder_path) VALUES (?)",
                [(str(f),) for f in data.get("heuristic_folders", [])],
            )
            conn.executemany(
                "INSERT OR REPLACE INTO heuristic_extensions (extension) VALUES (?)",
                [(str(ext),) for ext in data.get("heuristic_extensions", [])],
            )
            if yara_rows:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO yara_rules (rule_name, rule_content, enabled, added_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    yara_rows,
                )
            if priority_rows:
                conn.executemany(
                    "INSERT OR REPLACE INTO file_type_priorities (extension, priority) VALUES (?, ?)",
                    priority_rows,
                )
            if behavioral_rows:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO behavioral_signatures (type, value, description)
                    VALUES (?, ?, ?)
                    """,
                    behavioral_rows,
                )
            conn.commit()

        self._mark_yara_rules_dirty()

    def get_summary(self) -> dict[str, int | str]:
        """Return counts of loaded signatures and version (read-through aware)."""
        if self.definition_store is not None:
            store = self.definition_store
            sha_defs = [d for d in store.get_sha256_definitions(only_enabled=True) if d.category != "test_artifact"]
            yara_defs = store.get_yara_rules(only_enabled=True)
            ext_count = len(store.get_indicators("suspicious_extensions"))
            dext_count = len(store.get_indicators("double_extension_patterns"))
            behav_count = sum(
                len(store.get_indicators(k))
                for k in store.indicator_kinds()
                if not k.startswith("file_type_priorities:") and k not in self._STRUCTURAL_INDICATOR_KINDS
            )
            counts: dict[str, int | str] = {
                "hashes": 0,
                "known_hashes": len(sha_defs),
                "extensions": ext_count,
                "double_extensions": dext_count,
                "yara_rules": len(yara_defs),
                "behavioral": behav_count,
                "version": store.version,
                "source_of_truth": self.source_of_truth,
                "total": len(sha_defs) + ext_count + dext_count + len(yara_defs) + behav_count,
            }
            return counts
        with closing(self._get_connection()) as conn:
            cursor = conn.cursor()
            counts = {}
            queries = (
                ("hashes", "SELECT COUNT(*) FROM hash_blacklist"),
                ("known_hashes", "SELECT COUNT(*) FROM known_malware_hashes"),
                ("extensions", "SELECT COUNT(*) FROM suspicious_extensions"),
                ("double_extensions", "SELECT COUNT(*) FROM double_extension_patterns"),
                ("yara_rules", "SELECT COUNT(*) FROM yara_rules"),
                ("behavioral", "SELECT COUNT(*) FROM behavioral_signatures"),
            )
            for key, query in queries:
                cursor.execute(query)
                counts[key] = int(cursor.fetchone()[0])
        counts["version"] = self.version
        counts["source_of_truth"] = self.source_of_truth
        counts["total"] = (
            int(counts["hashes"])
            + int(counts["known_hashes"])
            + int(counts["extensions"])
            + int(counts["double_extensions"])
            + int(counts["yara_rules"])
            + int(counts["behavioral"])
        )
        return counts

    def vacuum(self) -> None:
        """Compact SQLite database storage."""
        with closing(self._get_connection()) as conn:
            conn.execute("VACUUM")

    def reload(self, json_path: Optional[Path] = None) -> str:
        """Reload definitions from JSON (if available) and recompile YARA rules."""
        src = json_path or (signatures_path() if self._is_default_db else None)
        if src and src.exists():
            self.import_from_json(src)
        else:
            self._mark_yara_rules_dirty()
        return self.version

    # Indicator kinds consumed structurally by this store; every other kind is
    # mirrored into behavioral_signatures during store syncs.
    _STRUCTURAL_INDICATOR_KINDS = frozenset(
        {
            "suspicious_extensions",
            "double_extension_patterns",
            "heuristic_folders",
            "heuristic_extensions",
        }
    )

    def sync_with_definition_store(self, store: DefinitionStore) -> str:
        """Synchronize ALL compatibility tables with the authoritative core DefinitionStore."""
        target_version = store.version
        sha_defs = store.get_sha256_definitions(only_enabled=True)
        yara_defs = store.get_yara_rules(only_enabled=True)
        now = datetime.now().isoformat()

        with closing(self._get_connection()) as conn:
            for stmt in _CLEAR_SIGNATURE_SQL:
                conn.execute(stmt)
            self._invalidate_hash_cache()
            conn.execute(
                "INSERT INTO db_version (version, updated_at) VALUES (?, ?)",
                (target_version, now),
            )
            hash_rows = [
                (item.sha256, item.category, item.added_at or now)
                for item in sha_defs
                if item.category != "test_artifact"
            ]
            if hash_rows:
                conn.executemany(
                    "INSERT OR REPLACE INTO known_malware_hashes (hash, category, added_at) VALUES (?, ?, ?)",
                    hash_rows,
                )
            for rule in yara_defs:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO yara_rules (rule_name, rule_content, enabled, added_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (rule.rule_name, rule.rule_content, 1 if rule.enabled else 0, now),
                )
            for ext in store.get_indicators("suspicious_extensions"):
                conn.execute(
                    "INSERT OR REPLACE INTO suspicious_extensions (extension, description) VALUES (?, ?)",
                    (ext, None),
                )
            for pat in store.get_indicators("double_extension_patterns"):
                conn.execute(
                    "INSERT OR REPLACE INTO double_extension_patterns (pattern) VALUES (?)",
                    (pat,),
                )
            for folder in store.get_indicators("heuristic_folders"):
                conn.execute(
                    "INSERT OR REPLACE INTO heuristic_folders (folder_path) VALUES (?)",
                    (folder,),
                )
            for hext in store.get_indicators("heuristic_extensions"):
                conn.execute(
                    "INSERT OR REPLACE INTO heuristic_extensions (extension) VALUES (?)",
                    (hext,),
                )
            # File-type priorities and behavioral indicators live in the core
            # store as contextual indicators; mirror them into the legacy
            # compatibility tables so neither side drifts.
            for kind in store.indicator_kinds():
                if kind.startswith("file_type_priorities:"):
                    tier = kind.split(":", 1)[1]
                    for ext in store.get_indicators(kind):
                        conn.execute(
                            "INSERT OR REPLACE INTO file_type_priorities (extension, priority) VALUES (?, ?)",
                            (ext, tier),
                        )
                elif kind not in self._STRUCTURAL_INDICATOR_KINDS:
                    for val in store.get_indicators(kind):
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO behavioral_signatures (type, value, description)
                            VALUES (?, ?, ?)
                            """,
                            (kind, val, kind),
                        )
            conn.commit()

        self._mark_yara_rules_dirty()
        return self.version

    def sync_to_definition_store(self, store: DefinitionStore) -> dict[str, int]:
        """Migrate valid indicators and rules from this legacy store into authoritative DefinitionStore."""
        return store.migrate_legacy_signature_db(self.db_path)

    @classmethod
    def from_definition_store(
        cls, store: DefinitionStore, db_path: Optional[Path] = None
    ) -> "SignatureDatabase":
        """Create a SignatureDatabase compatibility view synchronized with an authoritative DefinitionStore."""
        inst = cls(db_path=db_path or (store.db_path.parent / "signatures.db"), auto_seed=False, definition_store=store)
        inst.sync_with_definition_store(store)
        return inst
