"""Tests for real-time protection."""

from pathlib import Path

from sentinel.core.models import ThreatType
from sentinel.core.realtime import RealTimeProtection


class TestRealTimeProtection:
    """Test suite for RealTimeProtection."""
    
    def test_realtime_initialization(self):
        """Test real-time protection initialization."""
        protection = RealTimeProtection()
        assert protection is not None
        assert protection.is_enabled() is False
    
    def test_enable_disable(self, temp_file_dir: Path):
        """Test enabling and disabling real-time protection."""
        protection = RealTimeProtection()
        
        # Enable
        result = protection.enable()
        assert result is True
        assert protection.is_enabled() is True
        
        # Disable
        result = protection.disable()
        assert result is True
        assert protection.is_enabled() is False
    
    def test_add_watch_path(self, temp_file_dir: Path):
        """Test adding a watch path."""
        protection = RealTimeProtection()
        protection.enable()
        
        result = protection.add_watch_path(temp_file_dir)
        assert result is True
        
        # Check path is in watched paths
        watched = protection.get_watched_paths()
        assert temp_file_dir in watched
        
        protection.disable()
    
    def test_remove_watch_path(self, temp_file_dir: Path):
        """Test removing a watch path."""
        protection = RealTimeProtection()
        protection.enable()
        protection.add_watch_path(temp_file_dir)
        
        result = protection.remove_watch_path(temp_file_dir)
        assert result is True
        
        protection.disable()
    
    def test_get_watched_paths(self, temp_file_dir: Path):
        """Test getting watched paths."""
        protection = RealTimeProtection()
        protection.enable()
        protection.add_watch_path(temp_file_dir)
        
        watched = protection.get_watched_paths()
        assert len(watched) > 0
        assert temp_file_dir in watched
        
        protection.disable()
    
    def test_scan_file_now_clean(self, protection: RealTimeProtection, temp_file_dir: Path):
        """Test manual scan of clean file."""
        clean_file = temp_file_dir / "clean.txt"
        clean_file.write_text("This is a clean file.")
        result = protection.scan_file_now(clean_file)
        assert result is None
    
    def test_scan_file_now_eicar(self, protection: RealTimeProtection, temp_file_dir: Path):
        """Test manual scan of EICAR file."""
        from sentinel.core.constants import EICAR_STRING
        eicar_file = temp_file_dir / "eicar.com"
        eicar_file.write_bytes(EICAR_STRING)
        
        result = protection.scan_file_now(eicar_file)
        assert result is not None
        # EICAR might be detected as TEST or SUSPICIOUS depending on extension checks
        assert result.threat_type in [ThreatType.TEST, ThreatType.SUSPICIOUS]
    
    def test_should_scan_file(self, protection: RealTimeProtection, temp_file_dir: Path):
        """Test file scanning decision logic."""
        # Create executable file
        exe_file = temp_file_dir / "test.exe"
        exe_file.write_text("test content")
        
        should_scan = protection._should_scan_file(exe_file)
        assert should_scan is True
    
    def test_should_scan_file_large(self, protection: RealTimeProtection, temp_file_dir: Path):
        """Test that large files are skipped."""
        protection.settings.max_file_size_mb = 50
        large_file = temp_file_dir / "large.txt"
        large_file.write_text("x" * 60 * 1024 * 1024)  # 60 MB
        
        should_scan = protection._should_scan_file(large_file)
        assert should_scan is False
    
    def test_get_statistics(self, temp_file_dir: Path):
        """Test getting protection statistics."""
        protection = RealTimeProtection()
        protection.enable()
        protection.add_watch_path(temp_file_dir)
        
        stats = protection.get_statistics()
        assert stats["enabled"] is True
        assert stats["watched_paths"] > 0
        assert "watched_paths_list" in stats
        
        protection.disable()
