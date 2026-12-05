"""Plugin registry for modular archive and container inspection."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from sentinel.engine.scanning.archive.apk_plugin import ApkArchivePlugin
from sentinel.engine.scanning.archive.base import ArchivePlugin, ArchiveScanContext
from sentinel.engine.scanning.archive.cab_plugin import CabArchivePlugin
from sentinel.engine.scanning.archive.chm_msi_plugin import ChmMsiContainerPlugin
from sentinel.engine.scanning.archive.installer_plugin import InstallerContainerPlugin
from sentinel.engine.scanning.archive.legacy_arc_plugin import LegacyArchivePlugin
from sentinel.engine.scanning.archive.limits import ResourceBudget
from sentinel.engine.scanning.archive.office_plugin import OfficeContainerPlugin
from sentinel.engine.scanning.archive.onenote_plugin import OneNoteContainerPlugin
from sentinel.engine.scanning.archive.pkg_plugin import PackageContainerPlugin
from sentinel.engine.scanning.archive.pyinstaller_plugin import PyInstallerArchivePlugin
from sentinel.engine.scanning.archive.rar_plugin import RarArchivePlugin
from sentinel.engine.scanning.archive.result import ArchiveScanOutcome
from sentinel.engine.scanning.archive.sevenzip_plugin import SevenZipArchivePlugin
from sentinel.engine.scanning.archive.tar_plugin import TarCompressedPlugin
from sentinel.engine.scanning.archive.zip_plugin import ZipArchivePlugin


def _read_header(path: Path, size: int = 512) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(size)
    except OSError:
        return b""


class ArchivePluginRegistry:
    """Registry managing content-identified archive and container inspection plugins."""

    def __init__(self, plugins: Optional[list[ArchivePlugin]] = None) -> None:
        self._plugins: list[ArchivePlugin] = []
        if plugins:
            for plugin in plugins:
                self.register(plugin)

    def register(self, plugin: ArchivePlugin) -> None:
        self._plugins = [p for p in self._plugins if p.plugin_id != plugin.plugin_id]
        self._plugins.append(plugin)
        self._plugins.sort(key=lambda p: (p.priority, p.plugin_id))

    @property
    def plugins(self) -> list[ArchivePlugin]:
        return list(self._plugins)

    def supports_file_type(self, file_type: str) -> bool:
        return any(file_type in plugin.supported_types for plugin in self._plugins)

    def get_plugin(
        self,
        archive_path: Path,
        *,
        file_type: str = "",
        header: Optional[bytes] = None,
    ) -> Optional[ArchivePlugin]:
        hdr = header if header is not None else _read_header(archive_path)
        for plugin in self._plugins:
            try:
                if plugin.can_handle(archive_path, hdr, file_type):
                    return plugin
            except Exception:
                continue
        return None

    def scan_archive(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        *,
        file_type: str = "",
        header: Optional[bytes] = None,
        budget: Optional[ResourceBudget] = None,
    ) -> Optional[ArchiveScanOutcome]:
        plugin = self.get_plugin(archive_path, file_type=file_type, header=header)
        if plugin is None:
            return None

        active_budget = budget or ResourceBudget()

        def scan_nested(member_path: Path, child_budget: ResourceBudget) -> Optional[ArchiveScanOutcome]:
            return self.scan_archive(
                member_path,
                inspect_file_fn,
                budget=child_budget,
            )

        ctx = ArchiveScanContext(
            inspect_file_fn=inspect_file_fn,
            scan_nested_fn=scan_nested,
            budget=active_budget,
        )
        return plugin.scan(archive_path, ctx)


def create_default_archive_registry() -> ArchivePluginRegistry:
    """Build the default registry with all built-in archive & container plugins."""
    return ArchivePluginRegistry(
        plugins=[
            ApkArchivePlugin(),
            ChmMsiContainerPlugin(),
            OfficeContainerPlugin(),
            CabArchivePlugin(),
            OneNoteContainerPlugin(),
            PyInstallerArchivePlugin(),
            PackageContainerPlugin(),
            TarCompressedPlugin(),
            SevenZipArchivePlugin(),
            RarArchivePlugin(),
            LegacyArchivePlugin(),
            ZipArchivePlugin(),
            InstallerContainerPlugin(),
        ]
    )
