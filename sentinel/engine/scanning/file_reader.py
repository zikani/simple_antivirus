"""Safe, non-executing streaming file reading helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional

from sentinel.engine.models import CancellationToken

CHUNK_SIZE = 65536  # 64 KB


def compute_sha256_streaming(
    file_path: Path,
    *,
    chunk_size: int = CHUNK_SIZE,
    cancellation_token: Optional[CancellationToken] = None,
) -> tuple[str, int]:
    """Compute SHA-256 digest and exact byte size via buffered streaming reads."""
    hasher = hashlib.sha256()
    total_bytes = 0
    with open(file_path, "rb") as handle:
        while True:
            if cancellation_token is not None and cancellation_token.is_cancelled:
                break
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
            total_bytes += len(chunk)
    return hasher.hexdigest().lower(), total_bytes


def read_header_bytes(file_path: Path, limit: int = 8192) -> bytes:
    """Safely read leading bytes for magic-byte file identification."""
    with open(file_path, "rb") as handle:
        return handle.read(limit)


def read_bounded_bytes(file_path: Path, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    """Read up to max_bytes from a file without loading oversized files unboundedly."""
    with open(file_path, "rb") as handle:
        return handle.read(max_bytes)
