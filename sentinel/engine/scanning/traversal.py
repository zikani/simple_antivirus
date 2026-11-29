"""Streaming directory traversal with normalized path exclusions and symlink safety."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional, Sequence

from sentinel.engine.models import CancellationToken, FileOutcome


@dataclass(frozen=True)
class DiscoveredItem:
    path: Path
    size_bytes: int = 0
    mtime_ns: int = 0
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
) -> Iterator[DiscoveredItem]:
    """
    Stream files from target roots using os.scandir without loading entire trees in memory.

    Never follows directory/file symlinks unless targeted directly as an explicit file.
    Reports inaccessible files/directories explicitly rather than silently dropping them.
    """
    user_excluded_roots = [normalize_path(p) for p in exclusions if p]
    sys_excluded_roots = [normalize_path(p) for p in system_exclusions if p]
    ext_set = {
        (e.lower() if e.startswith(".") else f".{e.lower()}")
        for e in excluded_extensions
        if e
    }

    for raw_root in roots:
        if cancellation_token and cancellation_token.is_cancelled:
            return

        root = Path(raw_root)
        if not root.exists():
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

        if root.is_file() or root.is_symlink():
            if root.is_symlink():
                yield DiscoveredItem(
                    path=root,
                    direct_outcome=FileOutcome.SKIPPED,
                    reason="Symbolic link skipped for scope safety.",
                )
                continue
            try:
                st = root.stat()
            except OSError as exc:
                yield DiscoveredItem(
                    path=root,
                    direct_outcome=FileOutcome.INACCESSIBLE,
                    reason=f"Stat failed: {exc}",
                )
                continue
            if root.suffix.lower() in ext_set:
                yield DiscoveredItem(
                    path=root,
                    size_bytes=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    direct_outcome=FileOutcome.SKIPPED,
                    reason=f"Excluded extension: {root.suffix.lower()}",
                )
                continue
            yield DiscoveredItem(path=root, size_bytes=st.st_size, mtime_ns=st.st_mtime_ns)
            continue

        # Iterative stack traversal using os.scandir -> O(depth) memory instead of O(total_files)
        dir_stack: list[Path] = [root]
        while dir_stack:
            if cancellation_token and cancellation_token.is_cancelled:
                return
            current_dir = dir_stack.pop()
            if is_path_excluded(current_dir, sys_excluded_roots) or is_path_excluded(
                current_dir, user_excluded_roots
            ):
                continue
            try:
                with os.scandir(current_dir) as it:
                    entries = list(it)
            except OSError as exc:
                yield DiscoveredItem(
                    path=current_dir,
                    direct_outcome=FileOutcome.INACCESSIBLE,
                    reason=f"Directory unreadable: {exc}",
                )
                continue

            for entry in entries:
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
                            dir_stack.append(entry_path)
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
                            size_bytes=st.st_size,
                            mtime_ns=st.st_mtime_ns,
                            direct_outcome=FileOutcome.SKIPPED,
                            reason=f"Excluded extension: {entry_path.suffix.lower()}",
                        )
                        continue
                    yield DiscoveredItem(
                        path=entry_path,
                        size_bytes=st.st_size,
                        mtime_ns=st.st_mtime_ns,
                    )
                except OSError as exc:
                    yield DiscoveredItem(
                        path=entry_path,
                        direct_outcome=FileOutcome.INACCESSIBLE,
                        reason=f"Entry inaccessible: {exc}",
                    )
