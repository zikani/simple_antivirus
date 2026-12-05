"""Backward-compatible facade delegating archive and container scanning to ArchivePluginRegistry."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Optional

from sentinel.engine.models import CancellationToken, FileOutcome
from sentinel.engine.scanning.archive import (
    MAX_ARCHIVE_HEADERS_EXAMINED,
    MAX_CENTRAL_DIRECTORY_BYTES,
    MAX_MEMBER_NAME_CHARS,
    ArchivePluginRegistry,
    ArchiveScanOutcome,
    RarArchivePlugin,
    ResourceBudget,
    SevenZipArchivePlugin,
    ZipArchivePlugin,
    create_default_archive_registry,
    is_safe_member_name as _is_safe_member_name,
    preflight_zip_eocd as _preflight_zip_eocd,
)
from sentinel.engine.scanning.archive.base import ArchiveScanContext
from sentinel.engine.scanning.archive.zip_plugin import is_zip_symlink as _is_zip_symlink


class ArchiveScanner:
    """
    Coordinates bounded, resource-limited archive and container inspection across all
    registered plugins (ZIP, 7z, RAR, TAR/GZIP/XZ/BZ2, CAB, APK, OOXML/OLE2, CHM/MSI,
    DEB/RPM, ARJ/LZH/ALZ/EGG/ACE, OneNote, PyInstaller, NSIS/Inno/SFX).
    """

    def __init__(self, registry: Optional[ArchivePluginRegistry] = None) -> None:
        self.registry = registry or create_default_archive_registry()

    def supports_file_type(self, file_type: str) -> bool:
        return file_type in (
            "zip_archive",
            "7z_archive",
            "rar_archive",
            "tar_archive",
            "gzip_archive",
            "xz_archive",
            "bzip2_archive",
            "cab_archive",
            "apk_archive",
            "ooxml_container",
            "ole_compound",
            "chm_help",
            "msi_installer",
            "deb_package",
            "rpm_package",
            "arj_archive",
            "lzh_archive",
            "alz_archive",
            "egg_archive",
            "ace_archive",
            "onenote_package",
            "pyinstaller_bundle",
            "nsis_installer",
            "inno_installer",
            "sfx_archive",
        )

    def is_container(
        self,
        archive_path: Path,
        *,
        file_type: str = "",
        header: Optional[bytes] = None,
    ) -> bool:
        return self.registry.get_plugin(archive_path, file_type=file_type, header=header) is not None

    @staticmethod
    def _build_budget(
        *,
        depth: int = 1,
        max_depth: int = 3,
        max_expanded_bytes: int = 64 * 1024 * 1024,
        max_entries: int = 250,
        max_compression_ratio: float = 50.0,
        timeout_seconds: float = 10.0,
        cancellation_token: Optional[CancellationToken] = None,
        started_monotonic: Optional[float] = None,
        budget_state: Optional[dict[str, int]] = None,
    ) -> ResourceBudget:
        return ResourceBudget(
            depth=depth,
            max_depth=max_depth,
            max_entries=max_entries,
            max_expanded_bytes=max_expanded_bytes,
            max_entry_bytes=max_expanded_bytes,
            max_compression_ratio=max_compression_ratio,
            timeout_seconds=timeout_seconds,
            cancellation_token=cancellation_token,
            started_monotonic=started_monotonic if started_monotonic is not None else time.monotonic(),
            state=budget_state
            if budget_state is not None
            else {
                "expanded_bytes": 0,
                "declared_bytes": 0,
                "entries": 0,
                "headers_examined": 0,
            },
        )

    def scan_archive(
        self,
        archive_path: Path,
        file_type: str,
        inspect_file_fn: Callable[[Path], object],
        *,
        header: Optional[bytes] = None,
        **kwargs: object,
    ) -> Optional[ArchiveScanOutcome]:
        """Dispatch archive scanning cleanly to matching content-identified plugin."""
        budget = self._build_budget(**kwargs)  # type: ignore[arg-type]
        return self.registry.scan_archive(
            archive_path,
            inspect_file_fn,
            file_type=file_type,
            header=header,
            budget=budget,
        )

    def scan_zip(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        **kwargs: object,
    ) -> ArchiveScanOutcome:
        budget = self._build_budget(**kwargs)  # type: ignore[arg-type]
        ctx = ArchiveScanContext(
            inspect_file_fn=inspect_file_fn,
            scan_nested_fn=lambda p, b: self.registry.scan_archive(p, inspect_file_fn, budget=b),
            budget=budget,
        )
        return ZipArchivePlugin().scan(archive_path, ctx)

    def scan_7z(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        **kwargs: object,
    ) -> ArchiveScanOutcome:
        budget = self._build_budget(**kwargs)  # type: ignore[arg-type]
        ctx = ArchiveScanContext(
            inspect_file_fn=inspect_file_fn,
            scan_nested_fn=lambda p, b: self.registry.scan_archive(p, inspect_file_fn, budget=b),
            budget=budget,
        )
        return SevenZipArchivePlugin().scan(archive_path, ctx)

    def scan_rar(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        **kwargs: object,
    ) -> ArchiveScanOutcome:
        budget = self._build_budget(**kwargs)  # type: ignore[arg-type]
        ctx = ArchiveScanContext(
            inspect_file_fn=inspect_file_fn,
            scan_nested_fn=lambda p, b: self.registry.scan_archive(p, inspect_file_fn, budget=b),
            budget=budget,
        )
        return RarArchivePlugin().scan(archive_path, ctx)

    @staticmethod
    def map_non_clean_outcome(outcome: ArchiveScanOutcome) -> Optional[FileOutcome]:
        return outcome.to_file_outcome()


__all__ = [
    "ArchiveScanOutcome",
    "ArchiveScanner",
    "MAX_ARCHIVE_HEADERS_EXAMINED",
    "MAX_CENTRAL_DIRECTORY_BYTES",
    "MAX_MEMBER_NAME_CHARS",
    "_is_safe_member_name",
    "_is_zip_symlink",
    "_preflight_zip_eocd",
]
