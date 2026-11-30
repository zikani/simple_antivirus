"""SQLite-based signature database for virus definitions."""

from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    yara = None
    YARA_AVAILABLE = False

from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.validator import parse_version
from sentinel.utils.paths import app_data_dir, signatures_path

logger = logging.getLogger("sentinel.core.signature_db")


class SignatureDatabase:
    """SQLite-based signature database for virus definitions."""

    def __init__(self, db_path: Optional[Path] = None, auto_seed: bool = True):
        self._is_default_db = db_path is None
        self.db_path = db_path or app_data_dir() / "signatures.db"
        self._yara_rules: Optional["yara.Rules"] = None
        self._yara_compile_errors: list[str] = []
        self._connection: Optional[sqlite3.Connection] = None
        self._initialize_db(auto_seed=auto_seed)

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
                seed_ver = str(json.loads(seed_file.read_text(encoding="utf-8")).get("version", "1.0.0"))
                should_upgrade = parse_version(seed_ver) > parse_version(self.version)
            except Exception:
                should_upgrade = False

        if auto_seed and seed_file.exists() and (is_empty or should_upgrade):
            self.import_from_json(seed_file)
        else:
            self._load_yara_rules()

    def _load_yara_rules(self) -> None:
        """Load and validate YARA rules individually so one broken rule cannot crash the rest."""
        self._yara_compile_errors = []
        if not YARA_AVAILABLE or yara is None:
            return

        with closing(self._get_connection()) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT rule_name, rule_content FROM yara_rules WHERE enabled = 1"
            )
            rules_data = cursor.fetchall()

        if not rules_data:
            self._yara_rules = None
            return

        valid_rules: dict[str, str] = {}
        for row in rules_data:
            name = row["rule_name"]
            content = row["rule_content"]
            try:
                yara.compile(sources={name: content})
                valid_rules[name] = content
            except Exception as exc:
                msg = f"YARA compile error in rule {name}: {exc}"
                logger.warning(msg)
                self._yara_compile_errors.append(msg)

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
        """Get database version."""
        with closing(self._get_connection()) as conn:
            row = conn.execute(
                "SELECT version FROM db_version ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return row["version"] if row else "1.0.0"

    def set_version(self, version: str) -> None:
        """Set database version."""
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT INTO db_version (version, updated_at) VALUES (?, ?)",
                (version, datetime.now().isoformat()),
            )
            conn.commit()

    @property
    def hash_blacklist(self) -> list[str]:
        """Get hash blacklist."""
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT hash FROM hash_blacklist").fetchall()
            return [row["hash"] for row in rows]

    def add_hash(self, hash_value: str, category: Optional[str] = None) -> None:
        """Add hash to blacklist."""
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO hash_blacklist (hash, category, added_at) VALUES (?, ?, ?)",
                (hash_value, category, datetime.now().isoformat()),
            )
            conn.commit()

    def remove_hash(self, hash_value: str) -> None:
        """Remove hash from blacklist."""
        with closing(self._get_connection()) as conn:
            conn.execute("DELETE FROM hash_blacklist WHERE hash = ?", (hash_value,))
            conn.commit()

    @property
    def suspicious_extensions(self) -> list[str]:
        """Get suspicious extensions."""
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT extension FROM suspicious_extensions").fetchall()
            return [row["extension"] for row in rows]

    def add_suspicious_extension(self, extension: str, description: Optional[str] = None) -> None:
        """Add suspicious extension."""
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO suspicious_extensions (extension, description) VALUES (?, ?)",
                (extension, description),
            )
            conn.commit()

    @property
    def double_extension_patterns(self) -> list[str]:
        """Get double extension patterns."""
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT pattern FROM double_extension_patterns").fetchall()
            return [row["pattern"] for row in rows]

    def add_double_extension_pattern(self, pattern: str) -> None:
        """Add double extension pattern."""
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO double_extension_patterns (pattern) VALUES (?)",
                (pattern,),
            )
            conn.commit()

    @property
    def heuristic_folders(self) -> list[str]:
        """Get heuristic folders."""
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT folder_path FROM heuristic_folders").fetchall()
            return [row["folder_path"] for row in rows]

    def add_heuristic_folder(self, folder_path: str) -> None:
        """Add heuristic folder."""
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO heuristic_folders (folder_path) VALUES (?)",
                (folder_path,),
            )
            conn.commit()

    @property
    def heuristic_extensions(self) -> list[str]:
        """Get heuristic extensions."""
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT extension FROM heuristic_extensions").fetchall()
            return [row["extension"] for row in rows]

    def add_heuristic_extension(self, extension: str) -> None:
        """Add heuristic extension."""
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO heuristic_extensions (extension) VALUES (?)",
                (extension,),
            )
            conn.commit()

    @property
    def yara_rules(self) -> Optional["yara.Rules"]:
        """Get compiled YARA rules."""
        return self._yara_rules

    @property
    def yara_compile_errors(self) -> list[str]:
        """Diagnostic errors from last YARA rule compile."""
        return list(self._yara_compile_errors)

    def add_yara_rule(self, rule_name: str, rule_content: str, enabled: bool = True) -> None:
        """Add YARA rule after compile validation."""
        if YARA_AVAILABLE and yara is not None and enabled:
            try:
                yara.compile(sources={rule_name: rule_content})
            except Exception as exc:
                self._yara_compile_errors.append(f"{rule_name}: {exc}")
                logger.warning("Rejected invalid YARA rule %s: %s", rule_name, exc)
                return

        with closing(self._get_connection()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO yara_rules (rule_name, rule_content, enabled, added_at)
                VALUES (?, ?, ?, ?)
                """,
                (rule_name, rule_content, 1 if enabled else 0, datetime.now().isoformat()),
            )
            conn.commit()
        self._load_yara_rules()

    @property
    def file_type_priorities(self) -> dict:
        """Get file type priorities."""
        priorities: dict[str, list[str]] = {"high": [], "medium": [], "low": []}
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
        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO file_type_priorities (extension, priority) VALUES (?, ?)",
                (extension, priority),
            )
            conn.commit()

    @property
    def known_malware_hashes(self) -> dict:
        """Get known malware hashes by category."""
        hashes: dict[str, list[str]] = {}
        with closing(self._get_connection()) as conn:
            rows = conn.execute("SELECT hash, category FROM known_malware_hashes").fetchall()
        for row in rows:
            category = row["category"]
            hashes.setdefault(category, []).append(row["hash"])
        return hashes

    def add_known_malware_hash(self, hash_value: str, category: str) -> None:
        """Add known malware hash."""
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
        """Import signatures from JSON file."""
        if not json_path.exists():
            return

        with open(json_path, encoding="utf-8") as f:
            data = json.load(f)

        version = data.get("version", "1.0.0")
        self.set_version(version)

        for hash_value in data.get("hash_blacklist", []):
            self.add_hash(hash_value)

        for entry in data.get("verified_definitions", []):
            sha256 = str(entry.get("sha256", "")).strip()
            category = str(entry.get("category", "verified")).strip()
            if sha256 and category != "test_artifact":
                self.add_known_malware_hash(sha256, category)

        for ext in data.get("suspicious_extensions", []):
            self.add_suspicious_extension(ext)

        for pattern in data.get("double_extension_patterns", []):
            self.add_double_extension_pattern(pattern)

        for folder in data.get("heuristic_folders", []):
            self.add_heuristic_folder(folder)

        for ext in data.get("heuristic_extensions", []):
            self.add_heuristic_extension(ext)

        for i, rule_content in enumerate(data.get("yara_rules", [])):
            rule_text = str(rule_content)
            rule_name = f"rule_{i}"
            for line in rule_text.splitlines():
                stripped = line.strip()
                if stripped.startswith("rule "):
                    rule_name = stripped.split()[1].rstrip("{").strip()
                    break
            self.add_yara_rule(rule_name, rule_text)

        for priority, extensions in data.get("file_type_priorities", {}).items():
            for ext in extensions:
                self.set_file_type_priority(ext, priority)

        for category, hashes in data.get("known_malware_hashes", {}).items():
            for hash_value in hashes:
                self.add_known_malware_hash(hash_value, category)

        behavioral = data.get("behavioral_signatures", {})
        for sig_type, values in behavioral.items():
            for value in values:
                self.add_behavioral_signature(sig_type, str(value))

    def get_summary(self) -> dict[str, int | str]:
        """Return counts of loaded signatures and version."""
        with closing(self._get_connection()) as conn:
            cursor = conn.cursor()
            counts: dict[str, int | str] = {}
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
            self._load_yara_rules()
        return self.version

    def sync_with_definition_store(self, store: DefinitionStore) -> str:
        """Synchronize UI/compatibility SQLite tables with the authoritative core DefinitionStore."""
        target_version = store.version
        sha_defs = store.get_sha256_definitions(only_enabled=True)
        yara_defs = store.get_yara_rules(only_enabled=True)
        now = datetime.now().isoformat()

        with closing(self._get_connection()) as conn:
            conn.execute(
                "INSERT INTO db_version (version, updated_at) VALUES (?, ?)",
                (target_version, now),
            )
            for item in sha_defs:
                if item.category != "test_artifact":
                    conn.execute(
                        "INSERT OR REPLACE INTO known_malware_hashes (hash, category, added_at) VALUES (?, ?, ?)",
                        (item.sha256, item.category, item.added_at or now),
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
            conn.commit()

        self._load_yara_rules()
        return self.version
