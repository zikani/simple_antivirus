"""SQLite-based signature database for virus definitions."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

from sentinel.utils.paths import app_data_dir, signatures_path


class SignatureDatabase:
    """SQLite-based signature database for virus definitions."""
    
    def __init__(self, db_path: Optional[Path] = None, auto_seed: bool = True):
        self._is_default_db = db_path is None
        self.db_path = db_path or app_data_dir() / "signatures.db"
        self._yara_rules: Optional["yara.Rules"] = None
        self._connection: Optional[sqlite3.Connection] = None
        self._initialize_db(auto_seed=auto_seed)
    
    def _get_connection(self) -> sqlite3.Connection:
        """Get database connection (thread-safe)."""
        conn = sqlite3.connect(str(self.db_path))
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

        if auto_seed and is_empty and signatures_path().exists():
            self.import_from_json(signatures_path())
        else:
            self._load_yara_rules()
    
    def _load_yara_rules(self) -> None:
        """Load YARA rules from database."""
        if not YARA_AVAILABLE:
            return
        
        with closing(self._get_connection()) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT rule_name, rule_content FROM yara_rules WHERE enabled = 1
            """)
            rules_data = cursor.fetchall()

        if rules_data:
            try:
                rules_dict = {
                    row["rule_name"]: row["rule_content"]
                    for row in rules_data
                }
                self._yara_rules = yara.compile(sources=rules_dict)
            except Exception:
                self._yara_rules = None
        else:
            self._yara_rules = None
    
    def close(self) -> None:
        """Close database connection."""
        if self._connection:
            self._connection.close()
            self._connection = None
    
    @property
    def version(self) -> str:
        """Get database version."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT version FROM db_version ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        
        if row:
            return row["version"]
        return "1.0.0"
    
    def set_version(self, version: str) -> None:
        """Set database version."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO db_version (version, updated_at)
            VALUES (?, ?)
        """, (version, datetime.now().isoformat()))
        
        conn.commit()
    
    @property
    def hash_blacklist(self) -> list[str]:
        """Get hash blacklist."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT hash FROM hash_blacklist")
        return [row["hash"] for row in cursor.fetchall()]
    
    def add_hash(self, hash_value: str, category: Optional[str] = None) -> None:
        """Add hash to blacklist."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO hash_blacklist (hash, category, added_at)
            VALUES (?, ?, ?)
        """, (hash_value, category, datetime.now().isoformat()))
        
        conn.commit()
    
    def remove_hash(self, hash_value: str) -> None:
        """Remove hash from blacklist."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("DELETE FROM hash_blacklist WHERE hash = ?", (hash_value,))
        conn.commit()
    
    @property
    def suspicious_extensions(self) -> list[str]:
        """Get suspicious extensions."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT extension FROM suspicious_extensions")
        return [row["extension"] for row in cursor.fetchall()]
    
    def add_suspicious_extension(self, extension: str, description: Optional[str] = None) -> None:
        """Add suspicious extension."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO suspicious_extensions (extension, description)
            VALUES (?, ?)
        """, (extension, description))
        
        conn.commit()
    
    @property
    def double_extension_patterns(self) -> list[str]:
        """Get double extension patterns."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT pattern FROM double_extension_patterns")
        return [row["pattern"] for row in cursor.fetchall()]
    
    def add_double_extension_pattern(self, pattern: str) -> None:
        """Add double extension pattern."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO double_extension_patterns (pattern)
            VALUES (?)
        """, (pattern,))
        
        conn.commit()
    
    @property
    def heuristic_folders(self) -> list[str]:
        """Get heuristic folders."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT folder_path FROM heuristic_folders")
        return [row["folder_path"] for row in cursor.fetchall()]
    
    def add_heuristic_folder(self, folder_path: str) -> None:
        """Add heuristic folder."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO heuristic_folders (folder_path)
            VALUES (?)
        """, (folder_path,))
        
        conn.commit()
    
    @property
    def heuristic_extensions(self) -> list[str]:
        """Get heuristic extensions."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT extension FROM heuristic_extensions")
        return [row["extension"] for row in cursor.fetchall()]
    
    def add_heuristic_extension(self, extension: str) -> None:
        """Add heuristic extension."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO heuristic_extensions (extension)
            VALUES (?)
        """, (extension,))
        
        conn.commit()
    
    @property
    def yara_rules(self) -> Optional["yara.Rules"]:
        """Get compiled YARA rules."""
        return self._yara_rules
    
    def add_yara_rule(self, rule_name: str, rule_content: str, enabled: bool = True) -> None:
        """Add YARA rule."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO yara_rules (rule_name, rule_content, enabled, added_at)
            VALUES (?, ?, ?, ?)
        """, (rule_name, rule_content, 1 if enabled else 0, datetime.now().isoformat()))
        
        conn.commit()
        
        # Reload YARA rules
        self._load_yara_rules()
    
    @property
    def file_type_priorities(self) -> dict:
        """Get file type priorities."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT extension, priority FROM file_type_priorities")
        
        priorities = {"high": [], "medium": [], "low": []}
        for row in cursor.fetchall():
            ext = row["extension"]
            priority = row["priority"]
            if priority in priorities:
                priorities[priority].append(ext)
        
        return priorities
    
    def set_file_type_priority(self, extension: str, priority: str) -> None:
        """Set file type priority."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO file_type_priorities (extension, priority)
            VALUES (?, ?)
        """, (extension, priority))
        
        conn.commit()
    
    @property
    def known_malware_hashes(self) -> dict:
        """Get known malware hashes by category."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT hash, category FROM known_malware_hashes")
        
        hashes = {}
        for row in cursor.fetchall():
            category = row["category"]
            if category not in hashes:
                hashes[category] = []
            hashes[category].append(row["hash"])
        
        return hashes
    
    def add_known_malware_hash(self, hash_value: str, category: str) -> None:
        """Add known malware hash."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO known_malware_hashes (hash, category, added_at)
            VALUES (?, ?, ?)
        """, (hash_value, category, datetime.now().isoformat()))
        
        conn.commit()
    
    @property
    def behavioral_signatures(self) -> dict:
        """Get behavioral signatures."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT type, value, description FROM behavioral_signatures")
        
        signatures = {
            "suspicious_process_names": [],
            "suspicious_registry_keys": [],
            "suspicious_network_ports": []
        }
        
        for row in cursor.fetchall():
            sig_type = row["type"]
            value = row["value"]
            if sig_type in signatures:
                signatures[sig_type].append(value)
        
        return signatures
    
    def add_behavioral_signature(self, sig_type: str, value: str, description: Optional[str] = None) -> None:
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
        
        # Set version
        version = data.get("version", "1.0.0")
        self.set_version(version)
        
        # Import hash blacklist
        for hash_value in data.get("hash_blacklist", []):
            self.add_hash(hash_value)
        
        # Import suspicious extensions
        for ext in data.get("suspicious_extensions", []):
            self.add_suspicious_extension(ext)
        
        # Import double extension patterns
        for pattern in data.get("double_extension_patterns", []):
            self.add_double_extension_pattern(pattern)
        
        # Import heuristic folders
        for folder in data.get("heuristic_folders", []):
            self.add_heuristic_folder(folder)
        
        # Import heuristic extensions
        for ext in data.get("heuristic_extensions", []):
            self.add_heuristic_extension(ext)
        
        # Import YARA rules
        for i, rule_content in enumerate(data.get("yara_rules", [])):
            self.add_yara_rule(f"rule_{i}", rule_content)
        
        # Import file type priorities
        for priority, extensions in data.get("file_type_priorities", {}).items():
            for ext in extensions:
                self.set_file_type_priority(ext, priority)
        
        # Import known malware hashes
        for category, hashes in data.get("known_malware_hashes", {}).items():
            for hash_value in hashes:
                self.add_known_malware_hash(hash_value, category)
        
        # Import behavioral signatures
        behavioral = data.get("behavioral_signatures", {})
        for sig_type, values in behavioral.items():
            for value in values:
                self.add_behavioral_signature(sig_type, str(value))

    def get_summary(self) -> dict[str, int | str]:
        """Return counts of loaded signatures and version."""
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
        counts["total"] = (
            counts["hashes"]
            + counts["known_hashes"]
            + counts["extensions"]
            + counts["double_extensions"]
            + counts["yara_rules"]
            + counts["behavioral"]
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
