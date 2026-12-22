from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.engine.models import DetectionEvidence, EvidenceStrength, FileOutcome, FileScanResult, Verdict
from sentinel.engine.verdict import VerdictPolicy
from sentinel.engine.intelligence.validator import lint_yara_rule_structure, validate_yara_rule
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.detection import yara_engine
from sentinel.engine.scanning.cache import ScanCache
from sentinel.engine.scanning.archive.base import ArchiveScanContext
from sentinel.engine.scanning.archive.limits import ResourceBudget
from sentinel.engine.scanning.archive.result import ArchiveScanOutcome


def _evidence(*, definition_id: str, source: str = "curated-feed") -> DetectionEvidence:
    return DetectionEvidence(
        engine="yara_engine",
        engine_version="1.2.0",
        detector_id="sentinel.detector.yara",
        detector_version="1.2.0",
        detector_trust="builtin",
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
        detector_trust="builtin",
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



def test_scan_cache_round_trip_preserves_evidence_provenance(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    evidence = DetectionEvidence(
        engine="hash_engine",
        engine_version="1.1.0",
        detector_id="sentinel.detector.hash",
        detector_version="1.1.0",
        detector_trust="builtin",
        identifier="sample-definition",
        definition_id="sha256:sample",
        category="verified_hash",
        strength=EvidenceStrength.DEFINITIVE,
        description="Verified sample match",
        source="unit-test-feed",
        confidence="high",
        validation_tier="independently_validated",
        metadata={"review_status": "verified"},
        reference="https://example.invalid/sample",
    )
    result = FileScanResult(
        path=sample,
        status=FileOutcome.MALICIOUS,
        verdict=Verdict.MALICIOUS,
        file_type="binary",
        size_bytes=sample.stat().st_size,
        sha256="d" * 64,
        evidence=[evidence],
    )
    cache = ScanCache(tmp_path / "scan-cache.db")
    cache.store(
        result,
        mtime_ns=sample.stat().st_mtime_ns,
        engine_version="1.0.0",
        definition_version="1.0.0",
        definition_digest="definitions-v1",
        policy_sig="policy-v1",
    )
    cached = cache.lookup(
        path=sample,
        size_bytes=sample.stat().st_size,
        mtime_ns=sample.stat().st_mtime_ns,
        sha256="d" * 64,
        engine_version="1.0.0",
        definition_version="1.0.0",
        definition_digest="definitions-v1",
        policy_sig="policy-v1",
    )

    assert cached is not None
    assert cached.evidence[0].detector_id == "sentinel.detector.hash"
    assert cached.evidence[0].detector_trust == "builtin"
    assert cached.evidence[0].definition_id == "sha256:sample"
    assert cached.evidence[0].validation_tier == "independently_validated"
    assert cached.evidence[0].reference == "https://example.invalid/sample"



def test_verified_high_confidence_definition_can_produce_malicious_verdict() -> None:
    evidence = DetectionEvidence(
        engine="hash_engine",
        engine_version="1.1.0",
        detector_id="sentinel.detector.hash",
        detector_version="1.1.0",
        detector_trust="builtin",
        identifier="verified-hash",
        definition_id="sha256:verified",
        category="verified_hash",
        strength=EvidenceStrength.DEFINITIVE,
        description="Verified malware hash",
        source="trusted-feed",
        confidence="high",
        validation_tier="upstream_feed",
        metadata={"review_status": "verified", "revoked": False},
    )

    decision = VerdictPolicy.evaluate([evidence])

    assert decision.verdict == Verdict.MALICIOUS
    assert decision.auto_quarantine_eligible is True


def test_response_policy_rejects_unverified_strong_definition_evidence(tmp_path: Path) -> None:
    evidence = DetectionEvidence(
        engine="hash_engine",
        engine_version="1.1.0",
        detector_trust="builtin",
        identifier="experimental-hash",
        definition_id="sha256:experimental",
        category="verified_hash",
        strength=EvidenceStrength.DEFINITIVE,
        description="Experimental definition match",
        source="unreviewed-feed",
        confidence="high",
        validation_tier="upstream_feed",
        metadata={"review_status": "experimental"},
    )
    result = FileScanResult(
        path=tmp_path / "sample.bin",
        status=FileOutcome.MALICIOUS,
        verdict=Verdict.MALICIOUS,
        evidence=[evidence],
        file_identity_verified=True,
        snapshot_consistent=True,
    )

    allowed, reason = VerdictPolicy.is_action_allowed(result, "auto_quarantine")

    assert allowed is False
    assert "lacks definitive or strong" in reason



def test_archive_member_preserves_detection_definition_provenance(tmp_path: Path) -> None:
    member = tmp_path / "member.bin"
    member.write_bytes(b"archive member")
    evidence = DetectionEvidence(
        engine="hash_engine",
        engine_version="1.1.0",
        detector_id="sentinel.detector.hash",
        detector_version="1.1.0",
        detector_trust="builtin",
        identifier="archive-match",
        definition_id="sha256:archive-match",
        category="verified_hash",
        strength=EvidenceStrength.DEFINITIVE,
        description="Verified archive member match",
        source="unit-test-feed",
        confidence="high",
        validation_tier="independently_validated",
    )
    context = ArchiveScanContext(
        inspect_file_fn=lambda _path: [evidence],
        scan_nested_fn=lambda _path, _budget: None,
        budget=ResourceBudget(),
    )
    outcome = ArchiveScanOutcome()

    context.inspect_extracted_member(
        outcome,
        "nested/member.bin",
        member,
        plugin_id="zip",
    )

    assert len(outcome.evidence) == 1
    copied = outcome.evidence[0]
    assert copied.detector_id == "sentinel.detector.hash"
    assert copied.definition_id == "sha256:archive-match"
    assert copied.validation_tier == "independently_validated"
    assert copied.source == "unit-test-feed"


def test_nested_archive_budget_is_shared_across_parent_and_child() -> None:
    budget = ResourceBudget(max_entries=1, max_expanded_bytes=1024)
    child = budget.child()

    assert child.reserve_entry(128) is None
    assert "entry count exceeded" in str(budget.reserve_entry(128))
    assert budget.state["entries"] == 2



def test_context_only_and_single_source_signals_never_become_malicious() -> None:
    weak_a = DetectionEvidence(
        engine="heuristic_engine",
        engine_version="1.0.0",
        identifier="suspicious_extension",
        category="suspicious_extension",
        strength=EvidenceStrength.WEAK_CONTEXT,
        description="Unusual extension",
    )
    weak_b = DetectionEvidence(
        engine="heuristic_engine",
        engine_version="1.0.0",
        identifier="risky_folder",
        category="risky_folder",
        strength=EvidenceStrength.WEAK_CONTEXT,
        description="Risky folder",
    )
    moderate = DetectionEvidence(
        engine="static_pe",
        engine_version="1.0.0",
        identifier="section_anomaly",
        category="pe_anomaly",
        strength=EvidenceStrength.MODERATE,
        description="Unusual PE section",
    )

    assert VerdictPolicy.evaluate([weak_a, weak_b]).verdict == Verdict.CLEAN
    one_signal = VerdictPolicy.evaluate([moderate, weak_a])
    assert one_signal.verdict == Verdict.SUSPICIOUS
    assert one_signal.auto_quarantine_eligible is False


def test_conflicting_independent_moderate_signals_are_review_only() -> None:
    pe_signal = DetectionEvidence(
        engine="static_pe",
        engine_version="1.0.0",
        identifier="section_anomaly",
        category="pe_anomaly",
        strength=EvidenceStrength.MODERATE,
        description="Unusual PE section",
    )
    script_signal = DetectionEvidence(
        engine="script_analyzer",
        engine_version="1.0.0",
        identifier="obfuscated_script",
        category="script_obfuscation",
        strength=EvidenceStrength.MODERATE,
        description="Obfuscated script structure",
    )

    decision = VerdictPolicy.evaluate([pe_signal, script_signal])

    assert decision.verdict == Verdict.SUSPICIOUS
    assert decision.reason_code == "multiple_moderate_indicators"
    assert decision.auto_quarantine_eligible is False



def test_yara_unavailable_is_reported_as_disabled_not_compiled(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(yara_engine, "YARA_AVAILABLE", False)
    monkeypatch.setattr(yara_engine, "yara", None)
    store = DefinitionStore(tmp_path / "definitions.db")

    detector = yara_engine.YaraDetector(store)

    health = detector.health()
    assert health["status"] == "disabled"
    assert health["rules_loaded"] == 0
    assert health["rules_digest"] == ""



def test_untrusted_detector_cannot_promote_verified_definition_to_malicious() -> None:
    evidence = DetectionEvidence(
        engine="external_detector",
        engine_version="1.0.0",
        detector_id="third-party.detector",
        detector_version="1.0.0",
        detector_trust="untrusted",
        identifier="feed-match",
        definition_id="sha256:feed-match",
        category="verified_hash",
        strength=EvidenceStrength.DEFINITIVE,
        description="Third-party detector reported a match",
        source="trusted-feed",
        confidence="high",
        validation_tier="independently_validated",
        metadata={"review_status": "verified", "revoked": False},
    )

    decision = VerdictPolicy.evaluate([evidence])

    assert decision.verdict == Verdict.SUSPICIOUS
    assert decision.auto_quarantine_eligible is False



@pytest.mark.skipif(
    not yara_engine.YARA_AVAILABLE,
    reason="yara-python is not installed",
)
def test_yara_detector_reloads_same_version_rule_replacement(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "live-yara.db")
    store.set_version("1.0.0")

    def rule(marker: str) -> str:
        return f"""
rule Phase1_Live_Update {{
    meta:
        source = "phase1-live-update-test"
        rationale = "Verify same-version YARA rule replacement"
        severity = "malicious"
        confidence = "high"
    strings:
        $marker = "{marker}"
    condition:
        $marker
}}
"""

    store.add_yara_rule(
        "Phase1_Live_Update",
        rule("SENTINEL_OLD_MARKER"),
        source="phase1-live-update-test",
        rationale="Initial rule",
        version="1.0.0",
        review_status="verified",
        severity="malicious",
        validation_tier="independently_validated",
    )
    detector = yara_engine.YaraDetector(store)
    first = detector.scan_buffer(b"SENTINEL_OLD_MARKER")
    assert any(item.identifier == "Phase1_Live_Update" for item in first)
    first_digest = detector.rules_digest

    # Replace the rule without changing definition version or row count.
    store.add_yara_rule(
        "Phase1_Live_Update",
        rule("SENTINEL_NEW_MARKER"),
        source="phase1-live-update-test",
        rationale="Replacement rule",
        version="1.0.0",
        review_status="verified",
        severity="malicious",
        validation_tier="independently_validated",
    )

    second = detector.scan_buffer(b"SENTINEL_NEW_MARKER")
    assert any(item.identifier == "Phase1_Live_Update" for item in second)
    assert detector.rules_digest != first_digest
    assert detector.health()["loaded_definition_digest"] == store.content_digest()
