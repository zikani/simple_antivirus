"""Contextual location and file-size heuristic detector."""

from __future__ import annotations

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength


def _normalize_sep(path_str: str) -> str:
    return path_str.replace("\\", "/").lower()


class HeuristicDetector(BaseDetector):
    """
    Emits weak contextual evidence when small executables reside in high-risk drop folders.
    Never classifies benign files as malicious on its own.
    """

    detector_id = "sentinel.detector.heuristic"
    name = "heuristic_engine"
    version = "1.1.0"
    capabilities = (DetectorCapability.HEURISTIC.value,)

    def __init__(self, definition_store: DefinitionStore) -> None:
        self.definition_store = definition_store

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        folders = self.definition_store.get_indicators("heuristic_folders")
        exts = {e.lower() for e in self.definition_store.get_indicators("heuristic_extensions")}

        if not folders or not exts:
            return []

        norm_path = _normalize_sep(str(context.path))
        ext = context.path.suffix.lower()
        if ext not in exts:
            return []

        matched_folder = next(
            (f for f in folders if _normalize_sep(f) in norm_path),
            None,
        )
        if not matched_folder:
            return []

        threshold_bytes = {
            "low": int(0.05 * 1024 * 1024),
            "medium": int(0.1 * 1024 * 1024),
            "high": int(2.0 * 1024 * 1024),
        }.get(context.heuristic_sensitivity, int(0.1 * 1024 * 1024))

        if 0 < context.size_bytes < threshold_bytes:
            kb = context.size_bytes / 1024.0
            return [
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="small_executable_in_risk_folder",
                    category="contextual_heuristic",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=(
                        f"Small executable/script ({kb:.1f} KB) in drop folder '{matched_folder}'."
                    ),
                    file_hash=context.sha256,
                    metadata={"folder": matched_folder, "sensitivity": context.heuristic_sensitivity},
                )
            ]

        return []
