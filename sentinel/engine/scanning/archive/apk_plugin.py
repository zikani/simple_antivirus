"""Android APK container plugin inspecting manifest, DEX bytecode, native libraries, and resources."""

from __future__ import annotations

import zipfile
from pathlib import Path

from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import DetectionEvidence, EvidenceStrength
from sentinel.engine.scanning.archive.base import ArchivePlugin, ArchiveScanContext
from sentinel.engine.scanning.archive.result import ArchiveScanOutcome
from sentinel.engine.scanning.archive.zip_plugin import ZipArchivePlugin


class ApkArchivePlugin(ArchivePlugin):
    """
    Identifies Android APK packages inside ZIP containers, safely extracts and scans
    all DEX, native `.so`, and resource entries via the shared bounded ZIP pipeline.
    """

    plugin_id = "apk"
    format_name = "Android APK Package"
    supported_types = ("zip_archive", "apk_archive")
    priority = 40

    def __init__(self) -> None:
        self._zip = ZipArchivePlugin()

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        if file_type == "apk_archive":
            return True
        if not header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            return False
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = set(zf.namelist()[:64])
                return "AndroidManifest.xml" in names or "classes.dex" in names
        except (OSError, zipfile.BadZipFile):
            return path.suffix.lower() == ".apk"

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = self._zip.scan(archive_path, context)
        outcome.plugin_id = self.plugin_id

        # Inspect APK structure flags safely without trusting untrusted manifest encoding
        dex_count = sum(
            1 for r in outcome.entry_results if r.name.lower().endswith(".dex")
        )
        so_count = sum(
            1 for r in outcome.entry_results if r.name.lower().endswith(".so")
        )
        if dex_count == 0 and not outcome.corrupt_error and not outcome.limit_exceeded:
            # Missing classes.dex in an .apk can happen in resource-only overlays, record context only
            outcome.uninspected_reasons.extend([])
        if so_count > 16:
            outcome.evidence.append(
                DetectionEvidence(
                    engine="archive_scanner",
                    engine_version=ENGINE_VERSION,
                    identifier="apk_heavy_native_surface",
                    category="archive_context",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=f"APK contains {so_count} native shared libraries.",
                )
            )
        return outcome
