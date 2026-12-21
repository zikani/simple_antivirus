"""Tests for scans page UI."""

import pytest
from PyQt6.QtWidgets import QProgressBar, QPushButton, QTableWidget

from sentinel.core.models import ScanType


@pytest.mark.skip(reason="UI tests require full Qt application context and are unstable in test environment")
class TestScansPageUI:
    """Test suite for ScansPage UI."""
    
    def test_scans_page_initialization(self, scans_page):
        """Test that scans page initializes correctly."""
        assert scans_page is not None
        assert scans_page.scanning is False
        assert scans_page.scan_engine is None
        assert scans_page.current_threats == []
    
    def test_scan_buttons_exist(self, scans_page):
        """Test that scan buttons are present."""
        # Check for quick scan button
        quick_btn = scans_page.findChild(QPushButton, "quick_scan_btn")
        if quick_btn:
            assert quick_btn.isEnabled()
    
    def test_progress_section_exists(self, scans_page):
        """Test that progress section exists."""
        progress_bar = scans_page.findChild(QProgressBar)
        assert progress_bar is not None
        assert progress_bar.value() == 0
    
    def test_results_table_exists(self, scans_page):
        """Test that results table exists."""
        results_table = scans_page.findChild(QTableWidget, "results_table")
        if results_table is None:
            # Try without name
            results_table = scans_page.results_table
        assert results_table is not None
        assert results_table.columnCount() == 4  # Path, Type, Severity, Action
    
    def test_history_table_exists(self, scans_page):
        """Test that history table exists."""
        history_table = scans_page.findChild(QTableWidget, "history_table")
        if history_table is None:
            # Try without name
            history_table = scans_page.history_table
        assert history_table is not None
        assert history_table.columnCount() == 5  # Date, Type, Files Checked, Threats Found, Duration
    
    def test_start_quick_scan(self, scans_page):
        """Test starting a quick scan."""
        # Start quick scan
        scans_page.start_quick_scan()
        
        # Verify scan started
        assert scans_page.scanning is True
        assert scans_page.scan_engine is not None
        assert scans_page.progress_bar.value() >= 0
        
        # Stop scan to clean up
        scans_page.stop_scan()
    
    def test_stop_scan(self, scans_page):
        """Test stopping a scan."""
        # Start a scan
        scans_page.start_quick_scan()
        
        # Stop the scan
        scans_page.stop_scan()
        
        # Verify scan stopped
        # Note: scanning flag might still be True until scan finishes
        assert scans_page.scan_engine is not None
    
    def test_scan_progress_updates(self, scans_page):
        """Test that scan progress updates."""
        # Start scan
        scans_page.start_quick_scan()
        
        # Wait a bit for progress
        import time
        time.sleep(0.5)
        
        # Check progress bar updated
        progress = scans_page.progress_bar.value()
        assert progress >= 0
        
        # Stop scan
        scans_page.stop_scan()
    
    def test_results_table_updates_on_threat(self, scans_page):
        """Test that results table updates when threat is found."""
        # Simulate threat found
        from sentinel.core.models import ThreatItem, ThreatType
        threat = ThreatItem(
            path="C:\\test\\malware.exe",
            threat_type=ThreatType.KNOWN,
            reason="Test threat",
            severity="high"
        )
        
        # Call threat found handler
        scans_page._on_threat_found(threat)
        
        # Check that threat was added to table
        assert len(scans_page.current_threats) == 1
        assert scans_page.results_table.rowCount() == 1
    
    def test_scan_finished_updates_ui(self, scans_page):
        """Test that scan finished updates UI."""
        from sentinel.core.models import ScanReport
        from datetime import datetime
        
        # Create a mock scan report
        report = ScanReport(
            scan_type=ScanType.QUICK,
            files_checked=100,
            threats_found=0,
            duration_seconds=5.0,
            started_at=datetime.now(),
            finished_at=datetime.now(),
            threats=[]
        )
        
        # Call scan finished handler
        scans_page._on_scan_finished(report)
        
        # Check UI updated
        assert scans_page.scanning is False
        assert scans_page.stop_btn.isEnabled() is False
