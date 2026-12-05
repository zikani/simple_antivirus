"""Tests for scan engine."""

from pathlib import Path

from sentinel.core.models import ScanType, ThreatItem, ThreatType
from sentinel.core.scanner import ScanEngine
from sentinel.core.settings import SettingsStore


class TestScanEngine:
    """Test suite for ScanEngine."""
    
    def test_scan_engine_initialization(self, temp_file_dir: Path):
        """Test scan engine initialization."""
        engine = ScanEngine(ScanType.QUICK, custom_path=str(temp_file_dir))
        assert engine.scan_type == ScanType.QUICK
        assert engine.custom_path == str(temp_file_dir)
    
    def test_collect_files_with_priority(self, temp_file_dir: Path):
        """Test file collection with priority."""
        # Create test files
        (temp_file_dir / "test.exe").write_text("exe content")
        (temp_file_dir / "test.txt").write_text("txt content")
        (temp_file_dir / "test.doc").write_text("doc content")
        
        engine = ScanEngine(ScanType.CUSTOM, custom_path=str(temp_file_dir))
        engine.signature_db.set_file_type_priority(".exe", "high")
        engine.signature_db.set_file_type_priority(".txt", "low")
        
        files = engine._collect_files_with_priority([temp_file_dir], [])
        assert len(files) == 3
        
        # Check that priorities are assigned
        priorities = [priority for _, priority in files]
        assert "high" in priorities
        assert "low" in priorities
    
    def test_priority_value(self):
        """Test priority value conversion."""
        engine = ScanEngine(ScanType.QUICK)
        assert engine._priority_value("high") == 3
        assert engine._priority_value("medium") == 2
        assert engine._priority_value("normal") == 1
        assert engine._priority_value("low") == 0
    
    def test_scan_file_clean(self, temp_file_dir: Path):
        """Test scanning a clean file."""
        clean_file = temp_file_dir / "clean.txt"
        clean_file.write_text("This is a clean file")
        
        engine = ScanEngine(ScanType.CUSTOM, custom_path=str(temp_file_dir))
        result = engine._scan_file(clean_file, max_size_mb=10, scan_large=True)
        
        assert result is None
    
    def test_scan_file_eicar(self, temp_file_dir: Path):
        """Test scanning an EICAR file."""
        from sentinel.core.constants import EICAR_STRING
        eicar_file = temp_file_dir / "eicar.com"
        eicar_file.write_bytes(EICAR_STRING)
        
        engine = ScanEngine(ScanType.CUSTOM, custom_path=str(temp_file_dir))
        result = engine._scan_file(eicar_file, max_size_mb=10, scan_large=True)
        
        assert result is not None
        # EICAR might be detected as TEST or SUSPICIOUS depending on extension checks
        assert result.threat_type in [ThreatType.TEST, ThreatType.SUSPICIOUS]
    
    def test_scan_file_size_limit(self, temp_file_dir: Path):
        """Test file size limit."""
        large_file = temp_file_dir / "large.txt"
        chunk = b"x" * (1024 * 1024)
        with large_file.open("wb") as fh:
            for _ in range(20):
                fh.write(chunk)  # 20 MB
        
        engine = ScanEngine(ScanType.CUSTOM, custom_path=str(temp_file_dir))
        result = engine._scan_file(large_file, max_size_mb=10, scan_large=False)
        
        assert result is None  # Should skip due to size limit
    
    def test_get_scan_roots_quick(self):
        """Test getting scan roots for quick scan."""
        engine = ScanEngine(ScanType.QUICK)
        roots = engine._get_scan_roots()
        assert len(roots) > 0
    
    def test_get_scan_roots_custom(self, temp_file_dir: Path):
        """Test getting scan roots for custom scan."""
        engine = ScanEngine(ScanType.CUSTOM, custom_path=str(temp_file_dir))
        roots = engine._get_scan_roots()
        assert len(roots) == 1
        assert roots[0] == temp_file_dir
    
    def test_stop_scan(self, temp_file_dir: Path):
        """Test stopping a scan."""
        engine = ScanEngine(ScanType.CUSTOM, custom_path=str(temp_file_dir))
        engine._stopped = False
        engine.stop()
        assert engine._stopped is True
