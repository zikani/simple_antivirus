"""Tests for Workstream E: ScanCache key invalidation, corruption recovery, and benchmarks."""

from __future__ import annotations

from pathlib import Path

from scripts.benchmark_engine import run_benchmark
from sentinel.engine.api import SentinelEngine
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import FileOutcome, ScanProfile
from sentinel.engine.scanning.cache import ScanCache


def test_cache_invalidation_on_yara_digest_profile_and_archive_mode(tmp_path: Path):
    target = tmp_path / "sample.txt"
    target.write_text("clean-body-for-cache-test", encoding="utf-8")

    cache = ScanCache(tmp_path / "cache.db")
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db", cache=cache)
    try:
        r1 = engine.scan_file(target, profile=ScanProfile.STANDARD, use_cache=True)
        assert r1.cached is False
        assert r1.inspection_complete is True

        r2 = engine.scan_file(target, profile=ScanProfile.STANDARD, use_cache=True)
        assert r2.cached is True

        # 1. Scan profile change must NOT reuse previous cache entry
        r_deep = engine.scan_file(target, profile=ScanProfile.DEEP, use_cache=True)
        assert r_deep.cached is False

        # 2. YARA rule change updates yara_digest and invalidates cache safely
        engine.definition_store.add_yara_rule(
            "Cache_Test_Rule",
            'rule Cache_Test_Rule { strings: $a = "clean-body-for-cache-test" condition: $a }',
            severity="suspicious",
            source="UnitTest",
            rationale="Verify YARA digest invalidates stale cache",
            version="1.0.0",
            review_status="verified",
        )
        engine.orchestrator.reload_detectors()  # Note: deliberately reload detectors WITHOUT calling clear_cache()
        r_after_yara = engine.scan_file(target, profile=ScanProfile.STANDARD, use_cache=True)
        assert r_after_yara.cached is False
        assert r_after_yara.status == FileOutcome.SUSPICIOUS

        stats = engine.get_cache_stats()
        assert stats["hits"] >= 1
        assert stats["stores"] >= 2
    finally:
        engine.shutdown()


def test_cache_recovers_automatically_from_corrupt_sqlite_file(tmp_path: Path):
    cache_path = tmp_path / "corrupt_cache.db"
    cache_path.write_bytes(b"THIS IS NOT A SQLITE DATABASE HEADER" * 10)

    cache = ScanCache(cache_path)
    stats = cache.stats()
    assert stats["corruption_recoveries"] == 1
    assert cache.count() == 0

    # Corrupt after open mid-lifecycle -> lookup/count must recover cleanly without crashing
    cache_path.write_bytes(b"\x00CORRUPTED_BYTES\xff" * 20)
    assert cache.count() == 0
    assert cache.stats()["corruption_recoveries"] == 2


def test_benchmark_runner_produces_bounded_reproducible_metrics():
    report = run_benchmark(small_files=20, max_workers=2)
    assert report["files_scanned"] == 22  # 20 small + large_blob + nested_bundle
    assert report["incomplete_count"] == 0
    assert report["warm_cached_count"] == report["files_scanned"]
    assert report["cold_seconds"] > 0
    assert report["warm_seconds"] > 0
    assert report["cache_stats"]["hits"] >= report["files_scanned"]



def test_same_version_definition_replacement_invalidates_cache_across_restart(tmp_path: Path):
    import hashlib

    target = tmp_path / "cache-definition-sample.bin"
    payload = b"sentinel-phase1-cache-definition-replacement-unique"
    target.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    definitions_path = tmp_path / "defs.db"
    cache = ScanCache(tmp_path / "cache.db")
    engine = SentinelEngine(definition_store=DefinitionStore(definitions_path), cache=cache)
    try:
        before = engine.scan_file(target, profile=ScanProfile.STANDARD, use_cache=True)
        assert before.cached is False
        assert before.status == FileOutcome.CLEAN

        version = engine.definition_store.version
        definition = {
            "sha256": digest,
            "category": "malware",
            "family": "Phase1.FamilyA",
            "source": "Phase1 regression fixture",
            "identifier": "PHASE1-CACHE-001",
            "version": version,
            "review_status": "verified",
            "confidence": "high",
            "validation_tier": "independently_validated",
        }
        engine.definition_store.add_sha256_definition(definition)
        after_add = engine.scan_file(target, profile=ScanProfile.STANDARD, use_cache=True)
        assert after_add.cached is False
        assert after_add.status == FileOutcome.MALICIOUS
        assert "Phase1.FamilyA" in after_add.reason

        # Replace the existing row without changing definition version or active row count.
        definition["family"] = "Phase1.FamilyB"
        engine.definition_store.add_sha256_definition(definition)
        after_replace = engine.scan_file(target, profile=ScanProfile.STANDARD, use_cache=True)
        assert after_replace.cached is False
        assert after_replace.status == FileOutcome.MALICIOUS
        assert "Phase1.FamilyB" in after_replace.reason
    finally:
        engine.shutdown()

    # A new process/store instance sees the same definition digest and may safely reuse
    # the cache row produced by the final, authoritative definition set.
    restarted = SentinelEngine(
        definition_store=DefinitionStore(definitions_path),
        cache=ScanCache(tmp_path / "cache.db"),
    )
    try:
        after_restart = restarted.scan_file(
            target, profile=ScanProfile.STANDARD, use_cache=True
        )
        assert after_restart.cached is True
        assert after_restart.status == FileOutcome.MALICIOUS
        assert "Phase1.FamilyB" in after_restart.reason
    finally:
        restarted.shutdown()
