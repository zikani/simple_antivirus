"""Contextual filename, extension, and type-mismatch indicator detector."""

from __future__ import annotations

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

BENIGN_DOCUMENT_EXTENSIONS = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt"}
)
EXECUTABLE_CONTENT_TYPES = frozenset({"pe_executable", "mz_binary", "elf_binary", "macho_binary"})


class SignatureIndicatorDetector(BaseDetector):
    """
    Produces low-confidence contextual evidence for suspicious/double extensions,
    and moderate evidence only when executable magic bytes masquerade under document extensions.
    """

    detector_id = "sentinel.detector.indicator"
    name = "signature_indicator"
    version = "1.1.0"
    capabilities = (DetectorCapability.INDICATOR.value,)

    def __init__(self, definition_store: DefinitionStore) -> None:
        self.definition_store = definition_store

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        evidence: list[DetectionEvidence] = []
        name_lower = context.path.name.lower()
        suffix_lower = context.path.suffix.lower()

        # 1. Extension vs content magic mismatch (stronger than filename alone)
        if suffix_lower in BENIGN_DOCUMENT_EXTENSIONS and context.file_type in EXECUTABLE_CONTENT_TYPES:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="extension_content_mismatch",
                    category="masquerading",
                    strength=EvidenceStrength.MODERATE,
                    description=(
                        f"File claims {suffix_lower} extension but contains {context.file_type} content."
                    ),
                    file_hash=context.sha256,
                )
            )

        # 2. Double extension pattern (e.g., invoice.pdf.exe)
        double_patterns = self.definition_store.get_indicators("double_extension_patterns")
        for pattern in double_patterns:
            pat = pattern.lower()
            if name_lower.endswith(pat):
                strength = (
                    EvidenceStrength.MODERATE
                    if context.file_type in EXECUTABLE_CONTENT_TYPES
                    else EvidenceStrength.WEAK_CONTEXT
                )
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        identifier=f"double_extension:{pat}",
                        category="double_extension",
                        strength=strength,
                        description=f"Double extension naming pattern: {pat}",
                        file_hash=context.sha256,
                    )
                )
                break

        # 3. Single risky extension -> strictly weak contextual evidence
        susp_exts = self.definition_store.get_indicators("suspicious_extensions")
        for ext in susp_exts:
            ext_l = ext.lower()
            if name_lower.endswith(ext_l):
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        identifier=f"extension:{ext_l}",
                        category="contextual_extension",
                        strength=EvidenceStrength.WEAK_CONTEXT,
                        description=f"Executable or script extension context: {ext_l}",
                        file_hash=context.sha256,
                    )
                )
                break

        return evidence
