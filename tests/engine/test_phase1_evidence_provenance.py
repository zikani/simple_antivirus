from __future__ import annotations

from sentinel.engine.models import DetectionEvidence, EvidenceStrength, Verdict
from sentinel.engine.verdict import VerdictPolicy


def _evidence(*, definition_id: str, source: str = "curated-feed") -> DetectionEvidence:
    return DetectionEvidence(
        engine="yara_engine",
        engine_version="1.2.0",
        detector_id="sentinel.detector.yara",
        detector_version="1.2.0",
        identifier="sample_rule",
        definition_id=definition_id,
        category="yara_suspicious",
        strength=EvidenceStrength.MODERATE,
        description=f"Matched {definition_id}",
        source=source,
        definition_version="1.4.0",
        confidence="medium",
        validation_tier="independently_validated",
        reference="https://example.invalid/rule",
    )


def test_detection_evidence_exposes_complete_provenance() -> None:
    evidence = _evidence(definition_id="yara:sample_rule")

    assert evidence.provenance_complete is True
    assert evidence.detector_id == "sentinel.detector.yara"
    assert evidence.validation_tier == "independently_validated"


def test_verdict_summary_preserves_definition_provenance() -> None:
    evidence = _evidence(definition_id="yara:sample_rule")

    decision = VerdictPolicy.evaluate([evidence])

    assert decision.verdict == Verdict.SUSPICIOUS
    assert decision.evidence_summary[0]["detector_id"] == "sentinel.detector.yara"
    assert decision.evidence_summary[0]["definition_id"] == "yara:sample_rule"
    assert decision.evidence_summary[0]["source"] == "curated-feed"
    assert decision.evidence_summary[0]["validation_tier"] == "independently_validated"
    assert decision.evidence_summary[0]["reference"] == "https://example.invalid/rule"


def test_distinct_definition_ids_are_not_collapsed_as_duplicate_evidence() -> None:
    first = _evidence(definition_id="yara:rule-a")
    second = _evidence(definition_id="yara:rule-b")

    decision = VerdictPolicy.evaluate([first, second])

    assert len(decision.evidence_summary) == 2
    assert decision.verdict == Verdict.SUSPICIOUS
