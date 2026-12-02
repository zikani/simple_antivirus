"""Safe, non-executing streaming file reading and shared identity snapshot helpers."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from sentinel.engine.models import CancellationToken

CHUNK_SIZE = 65536  # 64 KB
SHARED_CONTENT_BUFFER_LIMIT = 16 * 1024 * 1024  # 16 MiB bounded shared snapshot


@dataclass(frozen=True)
class FileSnapshot:
    """Captured header, bounded shared content, SHA-256, size, and kernel identity from one FD."""

    header: bytes
    sha256: str
    size_bytes: int
    device_id: int
    inode: int
    mtime_ns: int
    identity_verified: bool
    exceeded_limit: bool = False
    cancelled: bool = False
    content: Optional[bytes] = None
    content_complete: bool = False


def read_snapshot_for_scan(
    file_path: Path,
    *,
    header_limit: int = 8192,
    max_bytes: Optional[int] = None,
    content_limit: int = SHARED_CONTENT_BUFFER_LIMIT,
    chunk_size: int = CHUNK_SIZE,
    cancellation_token: Optional[CancellationToken] = None,
) -> FileSnapshot:
    """
    Open target once without following symlinks, verify S_ISREG, stream header,
    bounded shared content buffer, and SHA-256, and validate pre/post fstat identity
    so detectors share one atomic snapshot without re-opening the file independently.
    """
    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(file_path, open_flags)
    try:
        st_before = os.fstat(fd)
        if not stat.S_ISREG(st_before.st_mode):
            raise OSError(f"Refusing non-regular file: {file_path}")

        if max_bytes is not None and st_before.st_size > max_bytes:
            return FileSnapshot(
                header=b"",
                sha256="",
                size_bytes=int(st_before.st_size),
                device_id=int(st_before.st_dev),
                inode=int(st_before.st_ino),
                mtime_ns=int(st_before.st_mtime_ns),
                identity_verified=True,
                exceeded_limit=True,
                content=None,
                content_complete=False,
            )

        hasher = hashlib.sha256()
        header_buf = bytearray()
        content_buf = bytearray()
        content_truncated = False
        total_bytes = 0
        was_cancelled = False

        with os.fdopen(fd, "rb", closefd=False) as handle:
            while True:
                if cancellation_token is not None and cancellation_token.is_cancelled:
                    was_cancelled = True
                    break
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                if len(header_buf) < header_limit:
                    need = header_limit - len(header_buf)
                    header_buf.extend(chunk[:need])
                if len(content_buf) < content_limit:
                    take = content_limit - len(content_buf)
                    content_buf.extend(chunk[:take])
                    if len(chunk) > take:
                        content_truncated = True
                else:
                    content_truncated = True
                hasher.update(chunk)
                total_bytes += len(chunk)
                if max_bytes is not None and total_bytes > max_bytes:
                    return FileSnapshot(
                        header=bytes(header_buf),
                        sha256="",
                        size_bytes=total_bytes,
                        device_id=int(st_before.st_dev),
                        inode=int(st_before.st_ino),
                        mtime_ns=int(st_before.st_mtime_ns),
                        identity_verified=False,
                        exceeded_limit=True,
                        content=None,
                        content_complete=False,
                    )

        st_after = os.fstat(fd)
        identity_ok = (
            not was_cancelled
            and st_before.st_dev == st_after.st_dev
            and st_before.st_ino == st_after.st_ino
            and st_before.st_size == st_after.st_size
            and st_before.st_mtime_ns == st_after.st_mtime_ns
            and total_bytes == st_after.st_size
        )
        return FileSnapshot(
            header=bytes(header_buf),
            sha256=hasher.hexdigest().lower(),
            size_bytes=total_bytes,
            device_id=int(st_after.st_dev),
            inode=int(st_after.st_ino),
            mtime_ns=int(st_after.st_mtime_ns),
            identity_verified=identity_ok,
            exceeded_limit=False,
            cancelled=was_cancelled,
            content=bytes(content_buf) if identity_ok else None,
            content_complete=identity_ok and not content_truncated,
        )
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def read_identity_verified_bytes(
    file_path: Path,
    *,
    max_bytes: int = 4 * 1024 * 1024,
    expected_device_id: Optional[int] = None,
    expected_inode: Optional[int] = None,
    expected_mtime_ns: Optional[int] = None,
) -> bytes:
    """
    Fallback identity-pinned bounded read via O_NOFOLLOW when a detector needs bytes
    for an independently constructed FileContext or an oversized (>16 MiB) target.
    """
    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(file_path, open_flags)
    try:
        st_before = os.fstat(fd)
        if not stat.S_ISREG(st_before.st_mode):
            raise OSError(f"Refusing non-regular file: {file_path}")
        if expected_device_id is not None and int(st_before.st_dev) != int(expected_device_id):
            raise RuntimeError(f"File device changed before detector read: {file_path}")
        if expected_inode is not None and int(st_before.st_ino) != int(expected_inode):
            raise RuntimeError(f"File inode changed before detector read: {file_path}")
        if expected_mtime_ns is not None and int(st_before.st_mtime_ns) != int(expected_mtime_ns):
            raise RuntimeError(f"File mtime changed before detector read: {file_path}")

        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(max_bytes)

        st_after = os.fstat(fd)
        if (
            st_before.st_dev != st_after.st_dev
            or st_before.st_ino != st_after.st_ino
            or st_before.st_size != st_after.st_size
            or st_before.st_mtime_ns != st_after.st_mtime_ns
        ):
            raise RuntimeError(f"File mutated during detector read: {file_path}")
        return data
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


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
    return read_identity_verified_bytes(file_path, max_bytes=max_bytes)
