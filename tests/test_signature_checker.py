"""Tests for signature checker."""

from pathlib import Path

from sentinel.core.models import ThreatType
from sentinel.core.signatures import SignatureChecker


class TestSignatureChecker:
    """Test suite for SignatureChecker."""
    
    def test_check_eicar(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test EICAR detection."""
        from sentinel.core.constants import EICAR_STRING
        eicar_file = temp_file_dir / "eicar.txt"  # Use .txt to avoid suspicious extension detection
        eicar_file.write_bytes(EICAR_STRING)
        is_eicar, reason = signature_checker.check_eicar(eicar_file)
        assert is_eicar is True
        assert "EICAR" in reason
    
    def test_check_eicar_clean_file(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test EICAR detection on clean file."""
        clean_file = temp_file_dir / "clean.txt"
        clean_file.write_text("This is a clean file.")
        is_eicar, reason = signature_checker.check_eicar(clean_file)
        assert is_eicar is False
        assert reason == ""
    
    def test_check_suspicious_extension(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test suspicious extension detection."""
        # Add suspicious extension to database
        signature_checker.db.add_suspicious_extension(".testexe")
        
        # Create test file with suspicious extension
        test_file = temp_file_dir / "file.testexe"
        test_file.write_text("test content")
        
        is_suspicious, reason = signature_checker.check_suspicious_extension(test_file)
        assert is_suspicious is True
        assert ".testexe" in reason
    
    def test_check_double_extension(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test double extension detection."""
        # Add double extension pattern
        signature_checker.db.add_double_extension_pattern(".doc.exe")
        
        # Create test file with double extension
        test_file = temp_file_dir / "file.doc.exe"
        test_file.write_text("test content")
        
        is_double, reason = signature_checker.check_double_extension(test_file)
        assert is_double is True
        assert ".doc.exe" in reason
    
    def test_check_hash(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test hash blacklist detection."""
        # Create test file
        test_file = temp_file_dir / "test.txt"
        test_content = "test content for hash"
        test_file.write_text(test_content)
        
        # Calculate and add hash
        import hashlib
        sha256 = hashlib.sha256()
        sha256.update(test_content.encode())
        file_hash = sha256.hexdigest()
        
        signature_checker.db.add_hash(file_hash, "test")
        
        is_hash, reason = signature_checker.check_hash(test_file)
        assert is_hash is True
        assert "hash" in reason.lower()
    
    def test_get_file_priority(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test file priority detection."""
        # Set priorities
        signature_checker.db.set_file_type_priority(".exe", "high")
        signature_checker.db.set_file_type_priority(".txt", "low")
        
        exe_file = temp_file_dir / "test.exe"
        txt_file = temp_file_dir / "test.txt"
        
        exe_priority = signature_checker.get_file_priority(exe_file)
        txt_priority = signature_checker.get_file_priority(txt_file)
        
        assert exe_priority == "high"
        assert txt_priority == "low"
    
    def test_cache_functionality(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test scan caching."""
        test_file = temp_file_dir / "test.txt"
        test_file.write_text("test content")
        
        # First call - not cached
        result1 = signature_checker.check_cache(test_file)
        assert result1 is None
        
        # Add to cache
        signature_checker.update_cache(test_file, (ThreatType.SUSPICIOUS, "test"))
        
        # Second call - cached
        result2 = signature_checker.check_cache(test_file)
        assert result2 is not None
        assert result2[0] == ThreatType.SUSPICIOUS
    
    def test_clear_cache(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test cache clearing."""
        test_file = temp_file_dir / "test.txt"
        test_file.write_text("test content")
        
        signature_checker.update_cache(test_file, (ThreatType.SUSPICIOUS, "test"))
        signature_checker.clear_cache()
        
        result = signature_checker.check_cache(test_file)
        assert result is None
    
    def test_classify_threat_eicar(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test full threat classification for EICAR."""
        from sentinel.core.constants import EICAR_STRING
        eicar_file = temp_file_dir / "eicar.txt"  # Use .txt to avoid suspicious extension detection
        eicar_file.write_bytes(EICAR_STRING)
        threat_type, reason = signature_checker.classify_threat(eicar_file)
        assert threat_type == ThreatType.TEST
        assert "EICAR" in reason
    
    def test_classify_threat_clean(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test full threat classification for clean file."""
        clean_file = temp_file_dir / "clean.txt"
        clean_file.write_text("This is a clean file.")
        threat_type, reason = signature_checker.classify_threat(clean_file)
        assert threat_type is None
        assert reason == ""
    
    def test_classify_threat_with_cache_disabled(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test threat classification with cache disabled."""
        clean_file = temp_file_dir / "clean.txt"
        clean_file.write_text("This is a clean file.")
        threat_type, reason = signature_checker.classify_threat(clean_file, use_cache=False)
        assert threat_type is None
        assert reason == ""
    
    def test_check_behavioral_signature(self, signature_checker: SignatureChecker, temp_file_dir: Path):
        """Test behavioral signature checking."""
        # Add suspicious process name
        signature_checker.db.add_behavioral_signature("suspicious_process_names", "svchost.exe")
        
        # Create file with suspicious name
        test_file = temp_file_dir / "fake_svchost.exe"
        test_file.write_text("test content")
        
        is_behavioral, reason = signature_checker.check_behavioral_signature(test_file)
        assert is_behavioral is True
        assert "svchost.exe" in reason
