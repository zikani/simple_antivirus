from __future__ import annotations

from sentinel.engine.models import DetectionEvidence, EvidenceStrength, Verdict
from sentinel.engine.verdict import VerdictPolicy
from sentinel.engine.intelligence.validator import lint_yara_rule_structure, validate_yara_rule
from sentinel.engine.intelligence.definitions import DefinitionStore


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



def test_yara_validation_rejects_unreviewed_short_match_rule() -> None:
    rule = """
rule Short_Generic_Match {
    meta:
        source = "unit-test"
        rationale = "test rule"
        severity = "malicious"
    strings:
        $a = "MZ!!"
    condition:
        $a
}
"""
    validate_yara_rule("Short_Generic_Match", rule, require_provenance=True)
    findings = lint_yara_rule_structure("Short_Generic_Match", rule)
    assert any("short literal" in finding for finding in findings)


def test_yara_validation_accepts_provenanced_specific_rule() -> None:
    rule = """
rule Specific_Test_Match {
    meta:
        source = "unit-test"
        rationale = "specific test marker"
        severity = "suspicious"
    strings:
        $a = "SENTINEL_TEST_MARKER"
    condition:
        $a
}
"""
    validate_yara_rule("Specific_Test_Match", rule, require_provenance=True)



def test_unverified_definition_backed_strong_evidence_is_review_only() -> None:
    evidence = DetectionEvidence(
        engine="hash_engine",
        engine_version="1.1.0",
        detector_id="sentinel.detector.hash",
        detector_version="1.1.0",
        identifier="unreviewed-hash",
        definition_id="sha256:unreviewed",
        category="verified_hash",
        strength=EvidenceStrength.DEFINITIVE,
        description="Unreviewed hash definition match",
        source="external-feed",
        confidence="high",
        validation_tier="upstream_feed",
        metadata={"review_status": "experimental"},
    )

    decision = VerdictPolicy.evaluate([evidence])

    assert decision.verdict == Verdict.SUSPICIOUS
    assert decision.reason_code == "single_moderate_indicator"
    assert decision.auto_quarantine_eligible is False


def test_expired_or_low_confidence_definition_cannot_authorize_malicious_verdict() -> None:
    expired = _evidence(definition_id="sha256:expired")
    expired = DetectionEvidence(
        **{
            **expired.__dict__,
            "strength": EvidenceStrength.DEFINITIVE,
            "category": "verified_hash",
            "confidence": "high",
            "validation_tier": "upstream_feed",
            "metadata": {"review_status": "verified", "expires_at": "2020-01-01T00:00:00Z"},
        }
    )
    low_confidence = DetectionEvidence(
        **{
            **expired.__dict__,
            "identifier": "low-confidence",
            "definition_id": "sha256:low-confidence",
            "metadata": {"review_status": "verified"},
            "confidence": "low",
            "metadata": {"review_status": "verified"},
        }
    )

    for evidence in (expired, low_confidence):
        decision = VerdictPolicy.evaluate([evidence])
        assert decision.verdict == Verdict.SUSPICIOUS
        assert decision.auto_quarantine_eligible is False


def test_definition_content_digest_changes_for_same_version_and_counts(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "definitions.db")
    store.set_version("1.0.0")
    sha = "c" * 64
    store.add_sha256_definition(
        {
            "sha256": sha,
            "category": "malware",
            "family": "family-a",
            "source": "unit-test",
            "identifier": "sample",
            "version": "1.0.0",
            "review_status": "verified",
            "confidence": "high",
            "validation_tier": "independently_validated",
        }
    )
    first = store.content_digest()
    store.add_sha256_definition(
        {
            "sha256": sha,
            "category": "malware",
            "family": "family-b",
            "source": "unit-test",
            "identifier": "sample",
            "version": "1.0.0",
            "review_status": "verified",
            "confidence": "high",
            "validation_tier": "independently_validated",
        }
    )

    assert store.summary()["sha256_count"] == 1
    assert store.version == "1.0.0"
    assert store.content_digest() != first
