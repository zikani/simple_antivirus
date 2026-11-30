"""Streaming directory traversal with normalized path exclusions, loop guard, and memory bounds."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional, Sequence

from sentinel.engine.models import CancellationToken, FileOutcome

MAX_TRAVERSAL_DEPTH = 128
MAX_VISITED_DIRS = 250_000


@dataclass(frozen=True)
class DiscoveredItem:
    path: Path
    size_bytes: int = 0
    mtime_ns: int = 0
    device_id: int = 0
    inode: int = 0
    direct_outcome: Optional[FileOutcome] = None
    reason: str = ""


def normalize_path(path: Path | str) -> Path:
    """Resolve and normalize a path safely for prefix comparisons."""
    try:
        return Path(path).resolve(strict=False)
    except (OSError, RuntimeError):
        return Path(os.path.normpath(str(path)))


def is_path_excluded(candidate: Path, excluded_roots: Sequence[Path]) -> bool:
    """Return True if candidate matches or resides inside any excluded root."""
    norm_cand = normalize_path(candidate)
    cand_str = os.path.normcase(str(norm_cand))
    for root in excluded_roots:
        root_str = os.path.normcase(str(root))
        if cand_str == root_str or cand_str.startswith(root_str + os.sep):
            return True
    return False


def iter_scan_targets(
    roots: Sequence[Path],
    *,
    exclusions: Sequence[str] = (),
    excluded_extensions: Sequence[str] = (),
    system_exclusions: Sequence[Path] = (),
    cancellation_token: Optional[CancellationToken] = None,
    max_depth: int = MAX_TRAVERSAL_DEPTH,
) -> Iterator[DiscoveredItem]:
    """
    Stream files from target roots using os.scandir without loading file entries into memory.

    Never follows directory/file symlinks, prevents bind-mount/junction inode loops,
    and reports inaccessible/skipped items explicitly rather than dropping them.
    """
    user_excluded_roots = [normalize_path(p) for p in exclusions if p]
    sys_excluded_roots = [normalize_path(p) for p in system_exclusions if p]
    ext_set = {
        (e.lower() if e.startswith(".") else f".{e.lower()}")
        for e in excluded_extensions
        if e
    }
    visited_dirs: set[tuple[int, int]] = set()

    for raw_root in roots:
        if cancellation_token and cancellation_token.is_cancelled:
            return

        root = Path(raw_root)
        try:
            root_lstat = os.lstat(root)
        except OSError:
            yield DiscoveredItem(
                path=root,
                direct_outcome=FileOutcome.INACCESSIBLE,
                reason="Target path does not exist or is unreachable.",
            )
            continue

        if is_path_excluded(root, sys_excluded_roots):
            continue

        if is_path_excluded(root, user_excluded_roots):
            yield DiscoveredItem(
                path=root,
                direct_outcome=FileOutcome.SKIPPED,
                reason="Excluded by path policy.",
            )
            continue

        if stat.S_ISLNK(root_lstat.st_mode):
            yield DiscoveredItem(
                path=root,
                direct_outcome=FileOutcome.SKIPPED,
                reason="Symbolic link skipped for scope safety.",
            )
            continue

        if stat.S_ISREG(root_lstat.st_mode):
            if root.suffix.lower() in ext_set:
                yield DiscoveredItem(
                    path=root,
                    size_bytes=int(root_lstat.st_size),
                    mtime_ns=int(root_lstat.st_mtime_ns),
                    device_id=int(root_lstat.st_dev),
                    inode=int(root_lstat.st_ino),
                    direct_outcome=FileOutcome.SKIPPED,
                    reason=f"Excluded extension: {root.suffix.lower()}",
                )
                continue
            yield DiscoveredItem(
                path=root,
                size_bytes=int(root_lstat.st_size),
                mtime_ns=int(root_lstat.st_mtime_ns),
                device_id=int(root_lstat.st_dev),
                inode=int(root_lstat.st_ino),
            )
            continue

        if not stat.S_ISDIR(root_lstat.st_mode):
            yield DiscoveredItem(
                path=root,
                direct_outcome=FileOutcome.SKIPPED,
                reason="Unsupported non-regular filesystem object skipped.",
            )
            continue

        # Iterative stack traversal: streams file yields directly inside os.scandir without list(it)
        dir_stack: list[tuple[Path, int]] = [(root, 0)]
        root_key = (int(root_lstat.st_dev), int(root_lstat.st_ino))
        if root_key != (0, 0):
            visited_dirs.add(root_key)

        while dir_stack:
            if cancellation_token and cancellation_token.is_cancelled:
                return
            current_dir, depth = dir_stack.pop()
            if depth > max_depth:
                yield DiscoveredItem(
                    path=current_dir,
                    direct_outcome=FileOutcome.SKIPPED,
                    reason=f"Maximum directory traversal depth ({max_depth}) exceeded.",
                )
                continue

            if is_path_excluded(current_dir, sys_excluded_roots) or is_path_excluded(
                current_dir, user_excluded_roots
            ):
                continue

            pending_subdirs: list[tuple[Path, int]] = []
            try:
                with os.scandir(current_dir) as it:
                    for entry in it:
                        if cancellation_token and cancellation_token.is_cancelled:
                            return
                        entry_path = Path(entry.path)
                        try:
                            if entry.is_symlink():
                                yield DiscoveredItem(
                                    path=entry_path,
                                    direct_outcome=FileOutcome.SKIPPED,
                                    reason="Symbolic link skipped.",
                                )
                                continue
                            if is_path_excluded(entry_path, sys_excluded_roots):
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if not is_path_excluded(entry_path, user_excluded_roots):
                                    st_dir = entry.stat(follow_symlinks=False)
                                    dir_key = (int(st_dir.st_dev), int(st_dir.st_ino))
                                    if dir_key != (0, 0):
                                        if dir_key in visited_dirs:
                                            continue
                                        if len(visited_dirs) < MAX_VISITED_DIRS:
                                            visited_dirs.add(dir_key)
                                    pending_subdirs.append((entry_path, depth + 1))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            if is_path_excluded(entry_path, user_excluded_roots):
                                yield DiscoveredItem(
                                    path=entry_path,
                                    direct_outcome=FileOutcome.SKIPPED,
                                    reason="Excluded by path policy.",
                                )
                                continue
                            st = entry.stat(follow_symlinks=False)
                            if entry_path.suffix.lower() in ext_set:
                                yield DiscoveredItem(
                                    path=entry_path,
                                    size_bytes=int(st.st_size),
                                    mtime_ns=int(st.st_mtime_ns),
                                    device_id=int(st.st_dev),
                                    inode=int(st.st_ino),
                                    direct_outcome=FileOutcome.SKIPPED,
                                    reason=f"Excluded extension: {entry_path.suffix.lower()}",
                                )
                                continue
                            yield DiscoveredItem(
                                path=entry_path,
                                size_bytes=int(st.st_size),
                                mtime_ns=int(st.st_mtime_ns),
                                device_id=int(st.st_dev),
                                inode=int(st.st_ino),
                            )
                        except OSError as exc:
                            yield DiscoveredItem(
                                path=entry_path,
                                direct_outcome=FileOutcome.INACCESSIBLE,
                                reason=f"Entry inaccessible: {exc}",
                            )
            except OSError as exc:
                yield DiscoveredItem(
                    path=current_dir,
                    direct_outcome=FileOutcome.INACCESSIBLE,
                    reason=f"Directory unreadable: {exc}",
                )
                continue

            if pending_subdirs:
                dir_stack.extend(reversed(pending_subdirs))
