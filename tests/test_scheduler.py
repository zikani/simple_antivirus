"""Tests for scan scheduler."""

from datetime import datetime, timedelta

from sentinel.core.models import ScanType
from sentinel.core.scheduler import ScanScheduler, ScheduleFrequency, ScheduledScan


class TestScheduledScan:
    """Test suite for ScheduledScan."""
    
    def test_scheduled_scan_initialization(self):
        """Test scheduled scan initialization."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        assert scan.scan_id == "test-id"
        assert scan.scan_type == ScanType.QUICK
        assert scan.frequency == ScheduleFrequency.DAILY
        assert scan.enabled is True
    
    def test_calculate_next_run_daily(self):
        """Test next run calculation for daily frequency."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY,
            scheduled_time="03:00"
        )
        assert scan.next_run is not None
        assert scan.next_run > datetime.now()
    
    def test_calculate_next_run_hourly(self):
        """Test next run calculation for hourly frequency."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.HOURLY
        )
        assert scan.next_run is not None
        assert scan.next_run > datetime.now()
        # Should be approximately 1 hour from now
        diff = scan.next_run - datetime.now()
        assert diff.total_seconds() < 3700  # Less than 1 hour 2 minutes
    
    def test_calculate_next_run_once(self):
        """Test next run calculation for once frequency."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.ONCE,
            scheduled_time="03:00"
        )
        assert scan.next_run is not None
        assert scan.next_run > datetime.now()
    
    def test_should_run(self):
        """Test should_run logic."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.ONCE
        )
        # Set next_run to past
        scan.next_run = datetime.now() - timedelta(minutes=5)
        assert scan.should_run() is True
    
    def test_should_run_disabled(self):
        """Test should_run when disabled."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.ONCE,
            enabled=False
        )
        scan.next_run = datetime.now() - timedelta(minutes=5)
        assert scan.should_run() is False
    
    def test_update_after_run_once(self):
        """Test update after run for once frequency."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.ONCE
        )
        scan.update_after_run()
        assert scan.enabled is False
        assert scan.last_run is not None
    
    def test_update_after_run_recurring(self):
        """Test update after run for recurring frequency."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        scan.update_after_run()
        assert scan.enabled is True
        assert scan.last_run is not None
        assert scan.next_run is not None
    
    def test_to_dict(self):
        """Test serialization to dict."""
        scan = ScheduledScan(
            scan_id="test-id",
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        data = scan.to_dict()
        assert data["scan_id"] == "test-id"
        assert data["scan_type"] == ScanType.QUICK.value
        assert data["frequency"] == ScheduleFrequency.DAILY.value
    
    def test_from_dict(self):
        """Test deserialization from dict."""
        data = {
            "scan_id": "test-id",
            "scan_type": ScanType.QUICK.value,
            "frequency": ScheduleFrequency.DAILY.value,
            "enabled": True,
            "custom_path": None,
            "scheduled_time": "03:00",
            "day_of_week": None,
            "day_of_month": None,
            "last_run": None,
            "next_run": None
        }
        scan = ScheduledScan.from_dict(data)
        assert scan.scan_id == "test-id"
        assert scan.scan_type == ScanType.QUICK
        assert scan.frequency == ScheduleFrequency.DAILY


class TestScanScheduler:
    """Test suite for ScanScheduler."""
    
    def test_scheduler_initialization(self, temp_db_path):
        """Test scheduler initialization."""
        scheduler = ScanScheduler()
        assert scheduler is not None
        assert scheduler.get_all_schedules() is not None
    
    def test_add_schedule(self):
        """Test adding a schedule."""
        scheduler = ScanScheduler()
        scan_id = scheduler.add_schedule(
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        assert scan_id is not None
        assert len(scan_id) > 0
        
        # Clean up
        scheduler.remove_schedule(scan_id)
    
    def test_remove_schedule(self):
        """Test removing a schedule."""
        scheduler = ScanScheduler()
        scan_id = scheduler.add_schedule(
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        
        result = scheduler.remove_schedule(scan_id)
        assert result is True
        
        # Try to remove again
        result = scheduler.remove_schedule(scan_id)
        assert result is False
    
    def test_enable_disable_schedule(self):
        """Test enabling and disabling a schedule."""
        scheduler = ScanScheduler()
        scan_id = scheduler.add_schedule(
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        
        # Disable
        scheduler.disable_schedule(scan_id)
        schedule = scheduler.get_schedule(scan_id)
        assert schedule.enabled is False
        
        # Enable
        scheduler.enable_schedule(scan_id)
        schedule = scheduler.get_schedule(scan_id)
        assert schedule.enabled is True
        
        # Clean up
        scheduler.remove_schedule(scan_id)
    
    def test_get_schedule(self):
        """Test getting a schedule."""
        scheduler = ScanScheduler()
        scan_id = scheduler.add_schedule(
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        
        schedule = scheduler.get_schedule(scan_id)
        assert schedule is not None
        assert schedule.scan_id == scan_id
        
        # Clean up
        scheduler.remove_schedule(scan_id)
    
    def test_get_all_schedules(self):
        """Test getting all schedules."""
        scheduler = ScanScheduler()
        
        # Add multiple schedules
        id1 = scheduler.add_schedule(ScanType.QUICK, ScheduleFrequency.DAILY)
        id2 = scheduler.add_schedule(ScanType.FULL, ScheduleFrequency.WEEKLY)
        
        schedules = scheduler.get_all_schedules()
        assert len(schedules) >= 2
        
        # Clean up
        scheduler.remove_schedule(id1)
        scheduler.remove_schedule(id2)
    
    def test_get_upcoming_scans(self):
        """Test getting upcoming scans."""
        scheduler = ScanScheduler()
        
        scan_id = scheduler.add_schedule(
            scan_type=ScanType.QUICK,
            frequency=ScheduleFrequency.DAILY
        )
        
        upcoming = scheduler.get_upcoming_scans(limit=5)
        assert len(upcoming) > 0
        
        # Clean up
        scheduler.remove_schedule(scan_id)
