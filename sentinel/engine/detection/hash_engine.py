"""SHA-256 exact-hash matching and EICAR verification detector."""

from __future__ import annotations

from sentinel.engine.config import EICAR_STRING
from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength


class HashDetector(BaseDetector):
    """Evaluates files against verified SHA-256 definitions and the EICAR test string."""

    detector_id = "sentinel.detector.hash"
    name = "hash_engine"
    version = "1.1.0"
    capabilities = (DetectorCapability.EXACT_HASH.value,)

    def __init__(self, definition_store: DefinitionStore) -> None:
        self.definition_store = definition_store

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        evidence: list[DetectionEvidence] = []

        # 1. Explicit EICAR standard verification check (header prefix)
        if context.header and EICAR_STRING in context.header[:128]:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="EICAR-STANDARD-TEST",
                    category="test_artifact",
                    strength=EvidenceStrength.DEFINITIVE,
                    description="EICAR standard antivirus test string detected (safe test artifact).",
                    file_hash=context.sha256,
                    source="EICAR Standard Anti-Virus Test File Specification",
                    definition_version=self.definition_store.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    confidence="definitive",
                    validation_tier="test_only",
                    definition_id="test:eicar-standard",
                )
            )
            return evidence

        # 2. Exact verified SHA-256 match
        if context.sha256:
            match = self.definition_store.lookup_sha256(context.sha256)
            if match is not None:
                is_test = match.category == "test_artifact"
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        identifier=match.identifier,
                        category="test_artifact" if is_test else "verified_hash",
                        strength=EvidenceStrength.DEFINITIVE,
                        description=(
                            f"EICAR verified test hash match ({match.family})"
                            if is_test
                            else f"Verified malware SHA-256 match: {match.family} ({match.category})"
                        ),
                        file_hash=context.sha256,
                        source=match.source,
                        definition_version=match.version,
                        metadata={
                            "family": match.family,
                            "review_status": match.review_status,
                            "expires_at": match.expires_at,
                            "revoked": match.revoked,
                            "validation_tier": match.validation_tier,
                        },
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        confidence=match.confidence,
                        validation_tier=match.validation_tier,
                        definition_id=match.definition_id,
                        reference=match.reference or None,
                    )
                )

        return evidence
