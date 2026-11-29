"""Base detector interface and shared inspection context."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Protocol, runtime_checkable

from sentinel.engine.models import CancellationToken, DetectionEvidence


@dataclass
class FileContext:
    """Immutable-by-convention metadata passed to every detector module."""

    path: Path
    file_type: str
    size_bytes: int
    sha256: Optional[str] = None
    header: bytes = b""
    yara_enabled: bool = True
    behavioral_enabled: bool = True
    heuristic_sensitivity: str = "medium"
    cancellation_token: Optional[CancellationToken] = None
    extra: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class Detector(Protocol):
    """Protocol implemented by pluggable Sentinel Core detection modules."""

    name: str
    version: str

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        ...


class BaseDetector(ABC):
    """Convenience base class for Sentinel Core detectors."""

    name: str = "base"
    version: str = "1.0.0"

    @abstractmethod
    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        """Inspect file context and return structured DetectionEvidence entries."""
