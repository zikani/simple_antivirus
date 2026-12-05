"""Unified recursive resource budget enforced across nested archive scans."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from sentinel.engine.models import CancellationToken

MAX_ARCHIVE_HEADERS_EXAMINED = 5000
MAX_CENTRAL_DIRECTORY_BYTES = 32 * 1024 * 1024
MAX_MEMBER_NAME_CHARS = 1024


@dataclass
class ResourceBudget:
    """
    Shared recursive resource budget across parent and nested containers.
    Nested children must instantiate via ``child()`` so they share ``state`` counters,
    ``started_monotonic``, and ``cancellation_token``.
    """

    depth: int = 1
    max_depth: int = 3
    max_entries: int = 250
    max_expanded_bytes: int = 64 * 1024 * 1024
    max_entry_bytes: int = 64 * 1024 * 1024
    max_compression_ratio: float = 50.0
    timeout_seconds: float = 10.0
    max_headers_examined: Optional[int] = None
    cancellation_token: Optional[CancellationToken] = None
    started_monotonic: float = field(default_factory=time.monotonic)
    state: dict[str, int] = field(
        default_factory=lambda: {
            "expanded_bytes": 0,
            "declared_bytes": 0,
            "entries": 0,
            "headers_examined": 0,
        }
    )

    def __post_init__(self) -> None:
        if self.max_headers_examined is None:
            self.max_headers_examined = max(MAX_ARCHIVE_HEADERS_EXAMINED, self.max_entries * 4)
        self.max_entry_bytes = min(self.max_entry_bytes, self.max_expanded_bytes)
        self.state.setdefault("expanded_bytes", 0)
        self.state.setdefault("declared_bytes", 0)
        self.state.setdefault("entries", 0)
        self.state.setdefault("headers_examined", 0)

    def child(self) -> ResourceBudget:
        """Create a depth+1 budget view sharing the exact parent mutable counters and deadline."""
        return ResourceBudget(
            depth=self.depth + 1,
            max_depth=self.max_depth,
            max_entries=self.max_entries,
            max_expanded_bytes=self.max_expanded_bytes,
            max_entry_bytes=self.max_entry_bytes,
            max_compression_ratio=self.max_compression_ratio,
            timeout_seconds=self.timeout_seconds,
            max_headers_examined=self.max_headers_examined,
            cancellation_token=self.cancellation_token,
            started_monotonic=self.started_monotonic,
            state=self.state,
        )

    def check_depth(self) -> Optional[str]:
        if self.depth > self.max_depth:
            return f"Maximum archive nesting depth ({self.max_depth}) reached."
        return None

    def check_cancelled(self) -> Optional[str]:
        if self.cancellation_token and self.cancellation_token.is_cancelled:
            return "Cancelled during archive inspection."
        return None

    def check_timeout(self) -> Optional[str]:
        if (time.monotonic() - self.started_monotonic) > self.timeout_seconds:
            return f"Archive inspection exceeded {self.timeout_seconds:.1f}s timeout."
        return None

    def consume_header(self) -> Optional[str]:
        limit = int(self.max_headers_examined or MAX_ARCHIVE_HEADERS_EXAMINED)
        self.state["headers_examined"] = self.state.get("headers_examined", 0) + 1
        if self.state["headers_examined"] > limit:
            return f"Archive central directory header budget exceeded ({limit})."
        return None

    def reserve_entry(self, declared_size: int = 0) -> Optional[str]:
        self.state["entries"] = self.state.get("entries", 0) + 1
        if self.state["entries"] > self.max_entries:
            return f"Archive entry count exceeded limit ({self.max_entries})."
        if declared_size > 0:
            if declared_size > self.max_entry_bytes:
                return f"Archive entry size ({declared_size} bytes) exceeds per-entry limit ({self.max_entry_bytes})."
            if (
                self.state.get("expanded_bytes", 0) + declared_size > self.max_expanded_bytes
                or self.state.get("declared_bytes", 0) + declared_size > self.max_expanded_bytes * 2
            ):
                return f"Archive expanded size exceeded limit ({self.max_expanded_bytes} bytes)."
            self.state["declared_bytes"] = self.state.get("declared_bytes", 0) + declared_size
        return None

    def consume_bytes(self, count: int) -> Optional[str]:
        if count <= 0:
            return None
        self.state["expanded_bytes"] = self.state.get("expanded_bytes", 0) + count
        if self.state["expanded_bytes"] > self.max_expanded_bytes:
            return f"Archive expanded bytes exceeded limit ({self.max_expanded_bytes})."
        return None

    def consume_entry(self, size_bytes: int = 0) -> Optional[str]:
        """Reserve an archive entry slot and charge its byte size against the recursive budget."""
        err = self.reserve_entry(declared_size=max(0, int(size_bytes)))
        if err:
            return err
        return self.consume_bytes(max(0, int(size_bytes)))
