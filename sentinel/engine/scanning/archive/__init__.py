"""Modular archive and container plugin package for Sentinel Core."""

from sentinel.engine.scanning.archive.apk_plugin import ApkArchivePlugin
from sentinel.engine.scanning.archive.base import ArchivePlugin, ArchiveScanContext, is_safe_member_name
from sentinel.engine.scanning.archive.cab_plugin import CabArchivePlugin
from sentinel.engine.scanning.archive.chm_msi_plugin import ChmMsiContainerPlugin
from sentinel.engine.scanning.archive.installer_plugin import InstallerContainerPlugin
from sentinel.engine.scanning.archive.legacy_arc_plugin import LegacyArchivePlugin
from sentinel.engine.scanning.archive.limits import (
    MAX_ARCHIVE_HEADERS_EXAMINED,
    MAX_CENTRAL_DIRECTORY_BYTES,
    MAX_MEMBER_NAME_CHARS,
    ResourceBudget,
)
from sentinel.engine.scanning.archive.office_plugin import OfficeContainerPlugin
from sentinel.engine.scanning.archive.onenote_plugin import OneNoteContainerPlugin
from sentinel.engine.scanning.archive.pkg_plugin import PackageContainerPlugin
from sentinel.engine.scanning.archive.pyinstaller_plugin import PyInstallerArchivePlugin
from sentinel.engine.scanning.archive.rar_plugin import RarArchivePlugin
from sentinel.engine.scanning.archive.registry import (
    ArchivePluginRegistry,
    create_default_archive_registry,
)
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)
from sentinel.engine.scanning.archive.sevenzip_plugin import SevenZipArchivePlugin
from sentinel.engine.scanning.archive.tar_plugin import TarCompressedPlugin
from sentinel.engine.scanning.archive.zip_plugin import ZipArchivePlugin, preflight_zip_eocd

__all__ = [
    "ApkArchivePlugin",
    "ArchivePlugin",
    "ArchivePluginRegistry",
    "ArchiveScanContext",
    "ArchiveScanOutcome",
    "CabArchivePlugin",
    "ChmMsiContainerPlugin",
    "EntryOutcomeStatus",
    "EntryResult",
    "InstallerContainerPlugin",
    "LegacyArchivePlugin",
    "MAX_ARCHIVE_HEADERS_EXAMINED",
    "MAX_CENTRAL_DIRECTORY_BYTES",
    "MAX_MEMBER_NAME_CHARS",
    "OfficeContainerPlugin",
    "OneNoteContainerPlugin",
    "PackageContainerPlugin",
    "PyInstallerArchivePlugin",
    "RarArchivePlugin",
    "ResourceBudget",
    "SevenZipArchivePlugin",
    "TarCompressedPlugin",
    "ZipArchivePlugin",
    "create_default_archive_registry",
    "is_safe_member_name",
    "preflight_zip_eocd",
]
