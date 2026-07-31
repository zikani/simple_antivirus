from sentinel.core.constants import MODULE_DEFINITIONS
from sentinel.core.database import Database
from sentinel.core.logger import ActivityLogger
from sentinel.core.models import (
    LogEntry,
    QuarantineRecord,
    ScanHistoryRecord,
    ScanReport,
    ScanType,
    ThreatItem,
    ThreatType,
)
from sentinel.core.modules import ModuleManager
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.realtime import RealTimeProtection
from sentinel.core.scheduler import ScanScheduler, ScheduleFrequency, ScheduledScan
from sentinel.core.scanner import ScanEngine
from sentinel.core.settings import SettingsStore
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker

# Legacy alias for backwards compatibility
SignatureDB = SignatureDatabase

__all__ = [
    "MODULE_DEFINITIONS",
    "Database",
    "ActivityLogger",
    "LogEntry",
    "QuarantineRecord",
    "ScanHistoryRecord",
    "ScanReport",
    "ScanType",
    "ThreatItem",
    "ThreatType",
    "ModuleManager",
    "QuarantineManager",
    "RealTimeProtection",
    "ScanScheduler",
    "ScheduleFrequency",
    "ScheduledScan",
    "ScanEngine",
    "SettingsStore",
    "SignatureChecker",
    "SignatureDatabase",
    "SignatureDB",
]
