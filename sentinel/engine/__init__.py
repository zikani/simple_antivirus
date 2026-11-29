"""Sentinel Core — Independent Python malware-scanning engine package."""

from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import ENGINE_VERSION, EngineConfig
from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    ScanProfile,
    ScanProgress,
    ScanRequest,
    ScanResult,
    ScanSummary,
    Verdict,
)
from sentinel.engine.verdict import VerdictPolicy

__all__ = [
    "ENGINE_VERSION",
    "CancellationToken",
    "DetectionEvidence",
    "EngineConfig",
    "EvidenceStrength",
    "FileOutcome",
    "FileScanResult",
    "ScanProfile",
    "ScanProgress",
    "ScanRequest",
    "ScanResult",
    "ScanSummary",
    "SentinelEngine",
    "Verdict",
    "VerdictPolicy",
]
