"""Unit tests for HashDetector, YaraDetector, and DefinitionStore validation."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import pytest

from sentinel.core.constants import EICAR_STRING
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.base import FileContext
from sentinel.engine.detection.yara_engine import YaraDetector
from sentinel.engine.errors import ValidationError
from sentinel.engine.intelligence.definitions import DefinitionStore, YaraRuleDefinition
from sentinel.engine.models import EvidenceStrength, FileOutcome, ScanRequest, Verdict
from sentinel.engine.scanning.cache import ScanCache


def test_verified_sha256_match_with_provenance(tmp_path: Path):
    sample = tmp_path / "malware_sim.bin"
    payload = b"unique-controlled-test-payload-987654"
    sample.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    store = DefinitionStore(tmp_path / "defs.db")
    store.add_sha256_definition(
        {
            "sha256": digest,
            "category": "trojan",
            "family": "TestFamily.A",
            "source": "Sentinel QA Corpus",
            "identifier": "QA-HASH-001",
            "version": "1.2.0",
            "review_status": "verified",
        }
    )

    engine = SentinelEngine(definition_store=store, cache=ScanCache(tmp_path / "cache.db"))
    res = engine.scan_file(sample)

    assert res.status == FileOutcome.MALICIOUS
    assert res.verdict == Verdict.MALICIOUS
    assert res.sha256 == digest
    assert any(
        e.engine == "hash_engine"
        and e.identifier == "QA-HASH-001"
        and e.source == "Sentinel QA Corpus"
        and e.definition_version == "1.2.0"
        for e in res.evidence
    )


def test_rejects_malformed_and_trivial_hashes(tmp_path: Path):
    store = DefinitionStore(tmp_path / "defs.db")

    # Too short / non-hex
    with pytest.raises(ValidationError):
        store.add_sha256_definition(
            {"sha256": "deadbeef", "source": "QA", "family": "Bad", "category": "trojan"}
        )

    # Empty-file SHA-256 must be rejected
    empty_sha = hashlib.sha256(b"").hexdigest()
    with pytest.raises(ValidationError):
        store.add_sha256_definition(
            {"sha256": empty_sha, "source": "QA", "family": "Empty", "category": "trojan"}
        )

    # Missing provenance source must be rejected
    valid_sha = hashlib.sha256(b"real-payload").hexdigest()
    with pytest.raises(ValidationError):
        store.add_sha256_definition({"sha256": valid_sha, "category": "trojan"})

    # Active DB remains clean
    assert store.summary()["sha256_count"] == 0


def test_eicar_classified_strictly_as_test_artifact(tmp_path: Path):
    eicar = tmp_path / "eicar.com"
    eicar.write_bytes(EICAR_STRING)

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    res = engine.scan_file(eicar)
    assert res.status == FileOutcome.TEST_ARTIFACT
    assert res.verdict == Verdict.TEST_ARTIFACT
    assert any(e.category == "test_artifact" for e in res.evidence)


def test_streaming_large_file_hash(tmp_path: Path):
    big = tmp_path / "large_clean.bin"
    big.write_bytes(b"Z" * (6 * 1024 * 1024))  # 6 MB

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    res = engine.scan_file(big)
    assert res.status == FileOutcome.CLEAN
    assert res.sha256 == hashlib.sha256(b"Z" * (6 * 1024 * 1024)).hexdigest()


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="POSIX chmod 000 check")
def test_unreadable_file_reported_as_inaccessible(tmp_path: Path):
    locked = tmp_path / "locked.bin"
    locked.write_text("secret")
    locked.chmod(0o000)
    try:
        engine = SentinelEngine.default(
            definitions_db_path=tmp_path / "defs.db",
            cache=ScanCache(tmp_path / "cache.db"),
        )
        summary = engine.scan(ScanRequest(target=locked)).summary
        assert summary.inaccessible == 1
        assert summary.clean == 0
    finally:
        locked.chmod(0o600)


def test_yara_detector_isolates_invalid_and_disabled_rules(tmp_path: Path):
    target = tmp_path / "fixture.txt"
    target.write_text("BAD_SIGNAL_XYZ")

    detector = YaraDetector()
    detector.load_rules_dict(
        {
            "broken_rule": YaraRuleDefinition(
                rule_name="broken_rule",
                rule_content="rule broken_rule { invalid syntax ??? }",
                source="QA",
                rationale="Broken test rule",
                version="1.0.0",
                review_status="verified",
                severity="malicious",
                enabled=True,
            ),
            "disabled_rule": YaraRuleDefinition(
                rule_name="disabled_rule",
                rule_content='rule disabled_rule { strings: $a = "BAD_SIGNAL_XYZ" condition: $a }',
                source="QA",
                rationale="Disabled test rule",
                version="1.0.0",
                review_status="disabled",
                severity="malicious",
                enabled=False,
            ),
            "valid_rule": YaraRuleDefinition(
                rule_name="valid_rule",
                rule_content='rule valid_rule { strings: $a = "BAD_SIGNAL_XYZ" condition: $a }',
                source="QA",
                rationale="Valid test rule",
                version="1.0.0",
                review_status="verified",
                severity="malicious",
                enabled=True,
            ),
        }
    )

    assert len(detector.compile_errors) == 1
    assert "broken_rule" in detector.compile_errors[0]

    ctx = FileContext(path=target, file_type="text", size_bytes=target.stat().st_size)
    evidence = detector.inspect(ctx)
    assert len(evidence) == 1
    assert evidence[0].identifier == "valid_rule"
    assert evidence[0].strength == EvidenceStrength.STRONG
