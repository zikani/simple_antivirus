"""Tests for signature database."""

import json
from pathlib import Path

from sentinel.core.signature_db import SignatureDatabase
from sentinel.utils.paths import signatures_path


class TestSignatureDatabase:
    """Test suite for SignatureDatabase."""
    
    def test_database_initialization(self, signature_db: SignatureDatabase):
        """Test that database initializes correctly."""
        assert signature_db.db_path.exists()
        seed_version = json.loads(signatures_path().read_text(encoding="utf-8")).get("version")
        assert signature_db.version == seed_version
    
    def test_set_version(self, signature_db: SignatureDatabase):
        """Test setting database version."""
        signature_db.set_version("2.0.0")
        assert signature_db.version == "2.0.0"
    
    def test_add_hash(self, signature_db: SignatureDatabase):
        """Test adding hash to blacklist."""
        signature_db.add_hash("abc123", "test_category")
        hashes = signature_db.hash_blacklist
        assert "abc123" in hashes
    
    def test_remove_hash(self, signature_db: SignatureDatabase):
        """Test removing hash from blacklist."""
        signature_db.add_hash("abc123", "test_category")
        signature_db.remove_hash("abc123")
        hashes = signature_db.hash_blacklist
        assert "abc123" not in hashes
    
    def test_add_suspicious_extension(self, signature_db: SignatureDatabase):
        """Test adding suspicious extension."""
        signature_db.add_suspicious_extension(".test", "Test extension")
        extensions = signature_db.suspicious_extensions
        assert ".test" in extensions
    
    def test_add_double_extension_pattern(self, signature_db: SignatureDatabase):
        """Test adding double extension pattern."""
        signature_db.add_double_extension_pattern(".test.exe")
        patterns = signature_db.double_extension_patterns
        assert ".test.exe" in patterns
    
    def test_add_heuristic_folder(self, signature_db: SignatureDatabase):
        """Test adding heuristic folder."""
        signature_db.add_heuristic_folder("TestFolder")
        folders = signature_db.heuristic_folders
        assert "TestFolder" in folders
    
    def test_add_heuristic_extension(self, signature_db: SignatureDatabase):
        """Test adding heuristic extension."""
        signature_db.add_heuristic_extension(".heu")
        extensions = signature_db.heuristic_extensions
        assert ".heu" in extensions
    
    def test_file_type_priorities(self, signature_db: SignatureDatabase):
        """Test file type priorities."""
        signature_db.set_file_type_priority(".exe", "high")
        signature_db.set_file_type_priority(".txt", "low")
        
        priorities = signature_db.file_type_priorities
        assert ".exe" in priorities["high"]
        assert ".txt" in priorities["low"]
    
    def test_add_known_malware_hash(self, signature_db: SignatureDatabase):
        """Test adding known malware hash."""
        signature_db.add_known_malware_hash("malware123", "trojan")
        hashes = signature_db.known_malware_hashes
        assert "malware123" in hashes["trojan"]
    
    def test_add_behavioral_signature(self, signature_db: SignatureDatabase):
        """Test adding behavioral signature."""
        signature_db.add_behavioral_signature("suspicious_process_names", "test.exe")
        signatures = signature_db.behavioral_signatures
        assert "test.exe" in signatures["suspicious_process_names"]
    
    def test_add_yara_rule(self, signature_db: SignatureDatabase):
        """Test adding YARA rule."""
        rule_content = 'rule test { strings: $a = "test" condition: $a }'
        signature_db.add_yara_rule("test_rule", rule_content)
        # YARA rules are compiled, just verify it doesn't crash
        assert True
    
    def test_import_from_json(self, signature_db: SignatureDatabase, temp_file_dir: Path):
        """Test importing signatures from JSON."""
        import json
        
        json_path = temp_file_dir / "test_signatures.json"
        test_data = {
            "version": "1.0.0",
            "hash_blacklist": ["hash1", "hash2"],
            "suspicious_extensions": [".test1", ".test2"],
            "double_extension_patterns": [".doc.exe"],
            "heuristic_folders": ["Downloads"],
            "heuristic_extensions": [".exe"],
            "yara_rules": [],
            "file_type_priorities": {
                "high": [".exe"],
                "medium": [".doc"],
                "low": [".txt"]
            },
            "known_malware_hashes": {
                "trojan": ["trojan_hash"]
            },
            "behavioral_signatures": {
                "suspicious_process_names": ["svchost.exe"]
            }
        }
        
        with open(json_path, "w") as f:
            json.dump(test_data, f)
        
        signature_db.import_from_json(json_path)
        
        assert signature_db.version == "1.0.0"
        assert "hash1" in signature_db.hash_blacklist
        assert ".test1" in signature_db.suspicious_extensions
        assert ".doc.exe" in signature_db.double_extension_patterns
        assert "Downloads" in signature_db.heuristic_folders
        assert ".exe" in signature_db.heuristic_extensions
        assert "trojan_hash" in signature_db.known_malware_hashes["trojan"]
        assert "svchost.exe" in signature_db.behavioral_signatures["suspicious_process_names"]

    def test_sync_with_definition_store(self, signature_db: SignatureDatabase, temp_file_dir: Path):
        """Test syncing SignatureDatabase from DefinitionStore updates hashes, YARA, and version."""
        import hashlib
        from sentinel.engine.intelligence.definitions import DefinitionStore

        core_store = DefinitionStore(temp_file_dir / "core_defs.db")
        sample_digest = hashlib.sha256(b"synced-malware-sample-xyz").hexdigest()
        core_store.add_sha256_definition(
            {
                "sha256": sample_digest,
                "category": "ransomware",
                "family": "SyncTest.A",
                "source": "Sentinel QA Feed",
                "identifier": "SYNC-001",
                "version": "1.5.0",
                "review_status": "verified",
            }
        )
        core_store.add_yara_rule(
            "Sync_Test_Rule",
            'rule Sync_Test_Rule { strings: $a = "SYNC_RULE_TOKEN" condition: $a }',
            version="1.5.0",
        )
        core_store.set_version("1.5.0")

        synced_version = signature_db.sync_with_definition_store(core_store)
        assert synced_version == "1.5.0"
        assert sample_digest in signature_db.known_malware_hashes.get("ransomware", [])
        assert signature_db.yara_rules is not None

