"""Typed telemetry events and alert models for Sentinel runtime behavioral detection."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class BehaviorSeverity(str, Enum):
    INFO = "info"
    SUSPICIOUS = "suspicious"
    HIGH = "high"
    CRITICAL = "critical"


class BehaviorCategory(str, Enum):
    PROCESS_LINEAGE = "process_lineage"
    PROCESS_EXECUTION = "process_execution"
    PERSISTENCE = "persistence"
    REGISTRY_TAMPER = "registry_tamper"
    RANSOMWARE = "ransomware"
    NETWORK_C2 = "network_c2"


@dataclass(frozen=True)
class ProcessEvent:
    """Normalized process creation or live snapshot record."""

    pid: int
    ppid: int
    name: str
    exe_path: str = ""
    cmdline: str = ""
    parent_name: str = ""
    username: str = ""
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class RegistryModificationEvent:
    """Normalized Windows Registry modification telemetry."""

    key_path: str
    value_name: str
    value_data: str
    operation: str = "set_value"  # set_value | create_key | delete_value
    pid: Optional[int] = None
    process_name: str = ""
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class FilePersistenceEvent:
    """Filesystem-backed persistence artifact creation/modification."""

    path: str
    operation: str = "created"  # created | modified
    pid: Optional[int] = None
    process_name: str = ""
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class FileActivityEvent:
    """Filesystem write/rename/delete telemetry for ransomware heuristic correlation."""

    path: str
    operation: str  # created | modified | renamed | deleted
    dest_path: str = ""
    pid: Optional[int] = None
    process_name: str = ""
    entropy: Optional[float] = None
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class NetworkEvent:
    """Outbound network endpoint activity linked to a process."""

    pid: Optional[int]
    process_name: str
    remote_ip: str
    remote_port: int
    protocol: str = "tcp"
    exe_path: str = ""
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class BehavioralAlert:
    """Concrete alert emitted by one of Sentinel's runtime behavioral detectors."""

    detector: str
    category: BehaviorCategory
    severity: BehaviorSeverity
    rule_id: str
    title: str
    description: str
    pid: Optional[int] = None
    process_name: str = ""
    target: str = ""
    mitre_technique: str = ""
    detected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class BehavioralSnapshotSummary:
    """Operational telemetry snapshot of BehavioralMonitorEngine."""

    monitoring_active: bool
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    suspicious_alerts: int
    tracked_processes: int
    canary_count: int
    poll_cycles: int
    last_poll_at: Optional[str] = None
    last_error: Optional[str] = None
