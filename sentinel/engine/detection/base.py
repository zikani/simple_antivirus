"""Base detector interface and shared snapshot inspection context."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import os
import stat
from pathlib import Path
from typing import Any, Optional, Protocol, runtime_checkable

from sentinel.engine.models import CancellationToken, DetectionEvidence


@dataclass
class FileContext:
    """Immutable-by-convention shared snapshot passed to every detector module."""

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
    content: Optional[bytes] = None
    content_complete: bool = False
    device_id: Optional[int] = None
    inode: Optional[int] = None
    mtime_ns: Optional[int] = None

    def read_bytes(self, max_bytes: Optional[int] = None) -> bytes:
        """
        Return leading bytes strictly from the shared scan snapshot when available,
        falling back to an O_NOFOLLOW identity-pinned read only for standalone callers
        or slices beyond an in-memory bounded prefix.
        """
        if self.content is not None:
            if max_bytes is None or len(self.content) >= max_bytes or self.content_complete:
                return self.content if max_bytes is None else self.content[:max_bytes]

        open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, open_flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f"Refusing non-regular file: {self.path}")
            if self.device_id is not None and int(st.st_dev) != int(self.device_id):
                raise RuntimeError(f"Snapshot inconsistency (device changed) for {self.path}")
            if self.inode is not None and int(st.st_ino) != int(self.inode):
                raise RuntimeError(f"Snapshot inconsistency (inode changed) for {self.path}")
            if self.mtime_ns is not None and int(st.st_mtime_ns) != int(self.mtime_ns):
                raise RuntimeError(f"Snapshot inconsistency (mtime changed) for {self.path}")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                data = handle.read(max_bytes) if max_bytes is not None else handle.read()
            st_after = os.fstat(fd)
            if (
                st.st_dev != st_after.st_dev
                or st.st_ino != st_after.st_ino
                or st.st_size != st_after.st_size
                or st.st_mtime_ns != st_after.st_mtime_ns
            ):
                raise RuntimeError(f"File mutated while detector read {self.path}")
            return data
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


@runtime_checkable
class Detector(Protocol):
    """Protocol implemented by pluggable Sentinel Core detection modules."""

    name: str
    version: str

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        ...


class BaseDetector(ABC):
    """Standard base class for Sentinel Core detectors with lifecycle & health contracts."""

    detector_id: str = "sentinel.detector.base"
    name: str = "base"
    version: str = "1.0.0"
    api_version: str = "2.0.0"
    trust_level: str = "builtin"
    max_timeout_seconds: Optional[float] = None
    max_evidence_count: int = 64
    declared_privileges: tuple[str, ...] = ("read_snapshot_only",)
    capabilities: tuple[str, ...] = ()

    def initialize(self) -> None:
        """Prepare detector resources before accepting inspections."""

    def reload(self) -> None:
        """Reload definitions or rules cleanly without leaving corrupt partial state."""

    def cleanup(self) -> None:
        """Release any held handles or compiled resources upon removal/shutdown."""

    def health(self) -> dict[str, Any]:
        """Return self-reported detector readiness/health metadata."""
        return {
            "detector_id": getattr(self, "detector_id", self.name),
            "name": self.name,
            "version": self.version,
            "api_version": getattr(self, "api_version", "2.0.0"),
            "trust_level": getattr(self, "trust_level", "builtin"),
            "max_timeout_seconds": getattr(self, "max_timeout_seconds", None),
            "max_evidence_count": int(getattr(self, "max_evidence_count", 64)),
            "declared_privileges": tuple(getattr(self, "declared_privileges", ("read_snapshot_only",))),
            "capabilities": tuple(getattr(self, "capabilities", ())),
            "status": "ready",
        }

    @abstractmethod
    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        """Inspect file context and return structured DetectionEvidence entries."""
