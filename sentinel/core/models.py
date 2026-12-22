"""Data models for Sentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class ScanType(str, Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"


class ThreatType(str, Enum):
    TEST = "TestThreat"
    KNOWN = "KnownThreat"
    SUSPICIOUS = "Suspicious"
    HEURISTIC = "Heuristic"


@dataclass
class ThreatItem:
    path: str
    threat_type: ThreatType
    reason: str
    severity: str = "medium"
    action: str = "detected"


@dataclass
class ScanReport:
    scan_type: ScanType
    files_checked: int
    threats_found: int
    duration_seconds: float
    started_at: datetime
    finished_at: datetime
    threats: list[ThreatItem] = field(default_factory=list)
    inspection_complete: bool = True
    completeness: str = "complete"
    cancelled: bool = False
    incomplete_files: int = 0
    skipped_files: int = 0
    inaccessible_files: int = 0
    error_files: int = 0
    incomplete_reasons: dict[str, int] = field(default_factory=dict)
    incomplete_items: list[dict[str, str]] = field(default_factory=list)


@dataclass
class LogEntry:
    id: Optional[int]
    time_str: str
    tag: str
    message: str
    created_at: datetime


@dataclass
class QuarantineRecord:
    id: int
    original_path: str
    quarantine_path: str
    filename: str
    threat_type: str
    reason: str
    quarantined_at: datetime
    sha256: str = ""


@dataclass
class ScanHistoryRecord:
    id: int
    scan_type: str
    files_checked: int
    threats_found: int
    duration_seconds: float
    started_at: datetime
    finished_at: datetime
    completeness: str = "complete"
    incomplete_files: int = 0
    incomplete_summary: str = ""
