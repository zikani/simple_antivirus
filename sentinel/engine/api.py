"""Stable, PyQt-independent public Python API for Sentinel Core."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.engine.config import EngineConfig
from sentinel.engine.detection.base import Detector
from sentinel.engine.detection.hash_engine import HashDetector
from sentinel.engine.detection.heuristic_engine import HeuristicDetector
from sentinel.engine.detection.script_analyzer import ScriptStaticAnalyzer
from sentinel.engine.detection.signature_engine import SignatureIndicatorDetector
from sentinel.engine.detection.static_analyzer import PEStaticAnalyzer
from sentinel.engine.detection.yara_engine import YaraDetector
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    CancellationToken,
    FileScanResult,
    ProgressCallback,
    ScanProfile,
    ScanRequest,
    ScanResult,
)
from sentinel.engine.orchestrator import ScanOrchestrator
from sentinel.engine.scanning.archive_scanner import ArchiveScanner
from sentinel.engine.scanning.cache import ScanCache, get_shared_scan_cache
from sentinel.utils.paths import app_data_dir, quarantine_dir, signatures_path


class SentinelEngine:
    """Primary entry point for standalone Python scanning without PyQt6."""

    def __init__(
        self,
        *,
        config: Optional[EngineConfig] = None,
        definition_store: Optional[DefinitionStore] = None,
        cache: Optional[ScanCache] = None,
        detectors: Optional[list[Detector]] = None,
        system_exclusions: Optional[list[Path]] = None,
    ) -> None:
        self.config = config or EngineConfig()
        if definition_store is not None:
            self.definition_store = definition_store
        else:
            default_db = app_data_dir() / "core_definitions.db"
            seed = signatures_path()
            self.definition_store = DefinitionStore(
                default_db, json_seed_path=seed if seed.exists() else None
            )

        self.cache = cache or get_shared_scan_cache()
        if detectors is None:
            detectors = [
                HashDetector(self.definition_store),
                YaraDetector(self.definition_store),
                SignatureIndicatorDetector(self.definition_store),
                HeuristicDetector(self.definition_store),
                PEStaticAnalyzer(),
                ScriptStaticAnalyzer(),
            ]

        if system_exclusions is None:
            data_dir = app_data_dir()
            system_exclusions = [
                quarantine_dir(),
                data_dir / "sentinel.db",
                data_dir / "signatures.db",
                data_dir / "core_definitions.db",
                data_dir / "scan_cache.db",
                data_dir / "definitions_lkg",
            ]

        self.orchestrator = ScanOrchestrator(
            config=self.config,
            definition_store=self.definition_store,
            detectors=detectors,
            cache=self.cache,
            archive_scanner=ArchiveScanner(),
            system_exclusions=system_exclusions,
        )

    @classmethod
    def default(
        cls,
        *,
        definitions_db_path: Optional[Path] = None,
        cache: Optional[ScanCache] = None,
    ) -> "SentinelEngine":
        """Construct a ready-to-use SentinelEngine with standard detectors and limits."""
        store = None
        if definitions_db_path is not None:
            seed = signatures_path()
            store = DefinitionStore(
                definitions_db_path, json_seed_path=seed if seed.exists() else None
            )
        return cls(definition_store=store, cache=cache)

    def register_detector(self, detector: Detector) -> None:
        """Register an additional custom detector module dynamically."""
        self.orchestrator.register_detector(detector)

    def remove_detector(self, name: str) -> bool:
        """Remove a detector module by name."""
        return self.orchestrator.remove_detector(name)

    def clear_cache(self) -> int:
        """Clear the underlying shared scan cache."""
        return self.cache.clear()

    def scan(
        self,
        request: ScanRequest,
        *,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> ScanResult:
        """Execute a single-file, directory, or multi-root scan."""
        return self.orchestrator.scan(request, progress_callback=progress_callback)

    def scan_file(
        self,
        path: Path | str,
        *,
        use_cache: bool = True,
        yara_enabled: bool = True,
        scan_archives: bool = True,
    ) -> FileScanResult:
        """Convenience helper to scan a single file and receive its FileScanResult."""
        req = ScanRequest(
            target=Path(path),
            profile=ScanProfile.CUSTOM,
            use_cache=use_cache,
            yara_enabled=yara_enabled,
            scan_archives=scan_archives,
            max_workers=1,
        )
        res = self.scan(req)
        if res.files:
            return res.files[0]
        raise FileNotFoundError(f"Scan produced no result for {path}")


__all__ = [
    "CancellationToken",
    "EngineConfig",
    "FileScanResult",
    "ProgressCallback",
    "ScanProfile",
    "ScanRequest",
    "ScanResult",
    "SentinelEngine",
]
