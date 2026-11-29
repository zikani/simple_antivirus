"""Scan scheduler for automated and recurring scans."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QObject, pyqtSignal, QTimer

from sentinel.core.models import ScanType
from sentinel.core.settings import SettingsStore
from sentinel.utils.paths import app_data_dir


class ScheduleFrequency(Enum):
    """Frequency options for scheduled scans."""
    ONCE = "once"
    HOURLY = "hourly"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"


class ScheduledScan:
    """Represents a scheduled scan configuration."""
    
    def __init__(
        self,
        scan_id: str,
        scan_type: ScanType,
        frequency: ScheduleFrequency,
        enabled: bool = True,
        custom_path: Optional[str] = None,
        scheduled_time: Optional[str] = None,  # HH:MM format
        day_of_week: Optional[int] = None,  # 0-6 (Monday-Sunday)
        day_of_month: Optional[int] = None,  # 1-31
        last_run: Optional[datetime] = None,
        next_run: Optional[datetime] = None,
    ):
        self.scan_id = scan_id
        self.scan_type = scan_type
        self.frequency = frequency
        self.enabled = enabled
        self.custom_path = custom_path
        self.scheduled_time = scheduled_time or "02:00"
        self.day_of_week = day_of_week
        self.day_of_month = day_of_month
        self.last_run = last_run
        self.next_run = next_run or self._calculate_next_run()
    
    def _calculate_next_run(self) -> datetime:
        """Calculate the next run time based on schedule configuration."""
        now = datetime.now()
        
        if self.frequency == ScheduleFrequency.ONCE:
            if self.scheduled_time:
                hour, minute = map(int, self.scheduled_time.split(":"))
                scheduled = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
                if scheduled <= now:
                    scheduled += timedelta(days=1)
                return scheduled
            return now + timedelta(minutes=5)
        
        elif self.frequency == ScheduleFrequency.HOURLY:
            return now + timedelta(hours=1)
        
        elif self.frequency == ScheduleFrequency.DAILY:
            if self.scheduled_time:
                hour, minute = map(int, self.scheduled_time.split(":"))
                scheduled = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
                if scheduled <= now:
                    scheduled += timedelta(days=1)
                return scheduled
            return now + timedelta(days=1)
        
        elif self.frequency == ScheduleFrequency.WEEKLY:
            if self.day_of_week is not None:
                days_ahead = (self.day_of_week - now.weekday()) % 7
                if days_ahead == 0:
                    days_ahead = 7
                target_date = now + timedelta(days=days_ahead)
                if self.scheduled_time:
                    hour, minute = map(int, self.scheduled_time.split(":"))
                    target_date = target_date.replace(hour=hour, minute=minute, second=0, microsecond=0)
                return target_date
            return now + timedelta(weeks=1)
        
        elif self.frequency == ScheduleFrequency.MONTHLY:
            if self.day_of_month is not None:
                target_date = now.replace(day=self.day_of_month)
                if target_date <= now:
                    # Move to next month
                    if now.month == 12:
                        target_date = target_date.replace(year=now.year + 1, month=1)
                    else:
                        target_date = target_date.replace(month=now.month + 1)
                if self.scheduled_time:
                    hour, minute = map(int, self.scheduled_time.split(":"))
                    target_date = target_date.replace(hour=hour, minute=minute, second=0, microsecond=0)
                return target_date
            return now + timedelta(days=30)
        
        return now + timedelta(days=1)
    
    def should_run(self) -> bool:
        """Check if the scheduled scan should run now."""
        if not self.enabled:
            return False
        if self.next_run is None:
            return False
        return datetime.now() >= self.next_run
    
    def update_after_run(self) -> None:
        """Update the schedule after a successful run."""
        self.last_run = datetime.now()
        
        if self.frequency == ScheduleFrequency.ONCE:
            self.enabled = False
        else:
            self.next_run = self._calculate_next_run()
    
    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "scan_id": self.scan_id,
            "scan_type": self.scan_type.value,
            "frequency": self.frequency.value,
            "enabled": self.enabled,
            "custom_path": self.custom_path,
            "scheduled_time": self.scheduled_time,
            "day_of_week": self.day_of_week,
            "day_of_month": self.day_of_month,
            "last_run": self.last_run.isoformat() if self.last_run else None,
            "next_run": self.next_run.isoformat() if self.next_run else None,
        }
    
    @classmethod
    def from_dict(cls, data: dict) -> "ScheduledScan":
        """Create from dictionary."""
        return cls(
            scan_id=data["scan_id"],
            scan_type=ScanType(data["scan_type"]),
            frequency=ScheduleFrequency(data["frequency"]),
            enabled=data.get("enabled", True),
            custom_path=data.get("custom_path"),
            scheduled_time=data.get("scheduled_time", "02:00"),
            day_of_week=data.get("day_of_week"),
            day_of_month=data.get("day_of_month"),
            last_run=datetime.fromisoformat(data["last_run"]) if data.get("last_run") else None,
            next_run=datetime.fromisoformat(data["next_run"]) if data.get("next_run") else None,
        )


class ScanScheduler(QObject):
    """Manages scheduled scans and triggers them at appropriate times."""
    
    scan_triggered = pyqtSignal(str, ScanType, str)  # scan_id, scan_type, custom_path
    
    def __init__(self, settings: Optional[SettingsStore] = None):
        super().__init__()
        self.settings = settings or SettingsStore()
        self.schedules: dict[str, ScheduledScan] = {}
        self._timer = QTimer()
        self._timer.timeout.connect(self._check_schedules)
        self._timer.start(60000)  # Check every minute
        self.load()
    
    def load(self) -> None:
        """Load scheduled scans from storage."""
        path = self._get_storage_path()
        if path.exists():
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                for scan_data in data.get("schedules", []):
                    schedule = ScheduledScan.from_dict(scan_data)
                    self.schedules[schedule.scan_id] = schedule
            except Exception:
                self.schedules = {}
    
    def save(self) -> None:
        """Save scheduled scans to storage."""
        path = self._get_storage_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            data = {
                "schedules": [schedule.to_dict() for schedule in self.schedules.values()]
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception:
            pass
    
    def _get_storage_path(self) -> Path:
        """Get the storage path for scheduled scans."""
        return app_data_dir() / "scheduled_scans.json"
    
    def add_schedule(
        self,
        scan_type: ScanType,
        frequency: ScheduleFrequency,
        custom_path: Optional[str] = None,
        scheduled_time: Optional[str] = None,
        day_of_week: Optional[int] = None,
        day_of_month: Optional[int] = None,
    ) -> str:
        """Add a new scheduled scan."""
        import uuid
        scan_id = str(uuid.uuid4())
        
        schedule = ScheduledScan(
            scan_id=scan_id,
            scan_type=scan_type,
            frequency=frequency,
            custom_path=custom_path,
            scheduled_time=scheduled_time,
            day_of_week=day_of_week,
            day_of_month=day_of_month,
        )
        
        self.schedules[scan_id] = schedule
        self.save()
        return scan_id
    
    def remove_schedule(self, scan_id: str) -> bool:
        """Remove a scheduled scan."""
        if scan_id in self.schedules:
            del self.schedules[scan_id]
            self.save()
            return True
        return False
    
    def enable_schedule(self, scan_id: str) -> bool:
        """Enable a scheduled scan."""
        if scan_id in self.schedules:
            self.schedules[scan_id].enabled = True
            self.schedules[scan_id].next_run = self.schedules[scan_id]._calculate_next_run()
            self.save()
            return True
        return False
    
    def disable_schedule(self, scan_id: str) -> bool:
        """Disable a scheduled scan."""
        if scan_id in self.schedules:
            self.schedules[scan_id].enabled = False
            self.save()
            return True
        return False
    
    def get_schedule(self, scan_id: str) -> Optional[ScheduledScan]:
        """Get a scheduled scan by ID."""
        return self.schedules.get(scan_id)
    
    def get_all_schedules(self) -> list[ScheduledScan]:
        """Get all scheduled scans."""
        return list(self.schedules.values())
    
    def _check_schedules(self) -> None:
        """Check if any scheduled scans should run."""
        for schedule in self.schedules.values():
            if schedule.should_run():
                self.scan_triggered.emit(
                    schedule.scan_id,
                    schedule.scan_type,
                    schedule.custom_path or ""
                )
                schedule.update_after_run()
                self.save()
    
    def update_schedule_after_run(self, scan_id: str) -> None:
        """Manually update a schedule after a run (for external triggers)."""
        if scan_id in self.schedules:
            self.schedules[scan_id].update_after_run()
            self.save()
    
    def get_next_run_time(self, scan_id: str) -> Optional[datetime]:
        """Get the next run time for a schedule."""
        schedule = self.schedules.get(scan_id)
        return schedule.next_run if schedule else None
    
    def get_upcoming_scans(self, limit: int = 5) -> list[tuple[ScheduledScan, datetime]]:
        """Get upcoming scans sorted by next run time."""
        upcoming = []
        for schedule in self.schedules.values():
            if schedule.enabled and schedule.next_run:
                upcoming.append((schedule, schedule.next_run))
        upcoming.sort(key=lambda x: x[1])
        return upcoming[:limit]
