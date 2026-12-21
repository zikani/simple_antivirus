"""Sentinel Core — Independent Python malware-scanning engine package."""

from __future__ import annotations

import importlib

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "ENGINE_VERSION": ("sentinel.engine.config", "ENGINE_VERSION"),
    "EngineConfig": ("sentinel.engine.config", "EngineConfig"),
    "SentinelEngine": ("sentinel.engine.api", "SentinelEngine"),
    "CancellationToken": ("sentinel.engine.models", "CancellationToken"),
    "DetectionEvidence": ("sentinel.engine.models", "DetectionEvidence"),
    "EvidenceStrength": ("sentinel.engine.models", "EvidenceStrength"),
    "FileOutcome": ("sentinel.engine.models", "FileOutcome"),
    "FileScanResult": ("sentinel.engine.models", "FileScanResult"),
    "ScanProfile": ("sentinel.engine.models", "ScanProfile"),
    "ScanProgress": ("sentinel.engine.models", "ScanProgress"),
    "ScanRequest": ("sentinel.engine.models", "ScanRequest"),
    "ScanResult": ("sentinel.engine.models", "ScanResult"),
    "ScanSummary": ("sentinel.engine.models", "ScanSummary"),
    "Verdict": ("sentinel.engine.models", "Verdict"),
    "VerdictPolicy": ("sentinel.engine.verdict", "VerdictPolicy"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str):
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
