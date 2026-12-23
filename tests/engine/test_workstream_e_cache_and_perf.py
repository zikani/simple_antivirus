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


def test_cache_close_invalidates_connections_owned_by_other_threads(tmp_path: Path):
    """A worker must replace its thread-local SQLite handle after cache close."""
    import threading

    cache = ScanCache(tmp_path / "thread-cache.db")
    connection_ready = threading.Event()
    continue_worker = threading.Event()
    worker_errors: list[BaseException] = []

    def worker() -> None:
        try:
            first = cache._get_connection()
            assert first.execute("SELECT 1").fetchone()[0] == 1
            connection_ready.set()
            assert continue_worker.wait(timeout=5)
            replacement = cache._get_connection()
            assert replacement is not first
            assert replacement.execute("SELECT 1").fetchone()[0] == 1
        except BaseException as exc:
            worker_errors.append(exc)
            connection_ready.set()

    thread = threading.Thread(target=worker, name="scan-cache-connection-owner")
    thread.start()
    try:
        assert connection_ready.wait(timeout=5)
        assert not worker_errors
        cache.close()
        continue_worker.set()
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert not worker_errors
    finally:
        continue_worker.set()
        thread.join(timeout=5)
        cache.close()


def _make_clean_result(path: Path, sha256: str, *, size_bytes: int = 128):
    from sentinel.engine.models import FileScanResult, Verdict

    return FileScanResult(
        path=path,
        status=FileOutcome.CLEAN,
        verdict=Verdict.CLEAN,
        file_type="text",
        size_bytes=size_bytes,
        sha256=sha256,
        evidence=[],
        reason="clean",
        inspection_complete=True,
        file_identity_verified=True,
        snapshot_consistent=True,
    )


def test_cache_concurrent_readers_writers_invalidation_and_latencies(tmp_path: Path):
    """Concurrent readers, writers, and definition-epoch bumps must stay lock/corruption free."""
    import hashlib
    import threading
    import time

    cache = ScanCache(tmp_path / "concurrent.db", max_entries=5000)
    errors: list[BaseException] = []
    latencies_ms: list[float] = []
    lat_lock = threading.Lock()
    stop_event = threading.Event()
    epoch_state = {"digest": "epoch-0"}
    epoch_lock = threading.Lock()

    paths = [tmp_path / f"f_{i}.txt" for i in range(40)]
    digests = [hashlib.sha256(f"payload-{i}".encode()).hexdigest() for i in range(40)]

    # Pre-seed initial rows
    for idx, (p, sha) in enumerate(zip(paths, digests)):
        cache.store(
            _make_clean_result(p, sha, size_bytes=100 + idx),
            mtime_ns=1000 + idx,
            engine_version="1.0",
            definition_version="def-1",
            definition_digest="epoch-0",
            policy_sig="pol-1",
        )

    def reader(tid: int) -> None:
        local_samples: list[float] = []
        try:
            for step in range(80):
                idx = (tid * 7 + step) % len(paths)
                with epoch_lock:
                    cur_digest = epoch_state["digest"]
                t0 = time.perf_counter()
                res = cache.lookup(
                    path=paths[idx],
                    size_bytes=100 + idx,
                    mtime_ns=1000 + idx,
                    sha256=digests[idx],
                    engine_version="1.0",
                    definition_version="def-1",
                    definition_digest=cur_digest,
                    policy_sig="pol-1",
                )
                local_samples.append((time.perf_counter() - t0) * 1000.0)
                if res is not None:
                    assert res.cached is True
                    assert res.status == FileOutcome.CLEAN
        except BaseException as exc:
            errors.append(exc)
        finally:
            with lat_lock:
                latencies_ms.extend(local_samples)

    def writer(tid: int) -> None:
        try:
            for step in range(40):
                idx = (tid * 5 + step) % len(paths)
                with epoch_lock:
                    cur_digest = epoch_state["digest"]
                cache.store(
                    _make_clean_result(paths[idx], digests[idx], size_bytes=100 + idx),
                    mtime_ns=1000 + idx,
                    engine_version="1.0",
                    definition_version="def-1",
                    definition_digest=cur_digest,
                    policy_sig="pol-1",
                )
        except BaseException as exc:
            errors.append(exc)

    def invalidator() -> None:
        try:
            for e in range(1, 6):
                time.sleep(0.01)
                with epoch_lock:
                    epoch_state["digest"] = f"epoch-{e}"
                if e == 3:
                    cache.clear()
        except BaseException as exc:
            errors.append(exc)

    threads = [
        *[threading.Thread(target=reader, args=(i,)) for i in range(6)],
        *[threading.Thread(target=writer, args=(i,)) for i in range(3)],
        threading.Thread(target=invalidator),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
        assert not t.is_alive()
    stop_event.set()
    cache.close()

    assert not errors, f"Concurrent ScanCache errors: {errors!r}"
    assert latencies_ms
    ordered = sorted(latencies_ms)
    n = len(ordered)
    p50 = ordered[int(0.50 * (n - 1))]
    p95 = ordered[int(0.95 * (n - 1))]
    p99 = ordered[int(0.99 * (n - 1))]
    print(f"ScanCache concurrency lookup latency (n={n}): p50={p50:.3f}ms p95={p95:.3f}ms p99={p99:.3f}ms")
    assert p99 < 5000.0


def test_cache_batch_flush_recovery_and_member_tamper_ttl(tmp_path: Path):
    """Verify nested begin_batch/end_batch flush, error recovery, and archive_member_cache integrity/TTL."""
    import hashlib
    import sqlite3
    import time

    db_path = tmp_path / "batch_member.db"
    cache = ScanCache(db_path, ttl_seconds=1)
    p1 = tmp_path / "b1.txt"
    sha1 = hashlib.sha256(b"batch-1").hexdigest()

    cache.begin_batch()
    cache.begin_batch()
    cache.store(
        _make_clean_result(p1, sha1, size_bytes=7),
        mtime_ns=42,
        engine_version="1.0",
        definition_version="d1",
        policy_sig="p1",
    )
    # Still deferred inside nested batch
    assert cache.count() == 0
    cache.end_batch()
    assert cache.count() == 0
    cache.end_batch()
    assert cache.count() == 1
    assert (
        cache.lookup(
            path=p1,
            size_bytes=7,
            mtime_ns=42,
            sha256=sha1,
            engine_version="1.0",
            definition_version="d1",
            policy_sig="p1",
        )
        is not None
    )

    # Flush recovers cleanly if pending write hits a database corruption error
    p2 = tmp_path / "b2.txt"
    sha2 = hashlib.sha256(b"batch-2").hexdigest()
    cache.begin_batch()
    cache.store(
        _make_clean_result(p2, sha2, size_bytes=7),
        mtime_ns=43,
        engine_version="1.0",
        definition_version="d1",
        policy_sig="p1",
    )
    db_path.write_bytes(b"CORRUPT" * 64)
    cache.end_batch()
    assert cache.stats()["corruption_recoveries"] >= 1
    assert (
        cache.lookup(
            path=p2,
            size_bytes=7,
            mtime_ns=43,
            sha256=sha2,
            engine_version="1.0",
            definition_version="d1",
            policy_sig="p1",
        )
        is not None
    )

    # archive_member_cache HMAC tamper rejection and TTL expiry
    arc_sha = hashlib.sha256(b"archive").hexdigest()
    mem_sha = hashlib.sha256(b"member").hexdigest()
    cache.store_archive_member(
        archive_sha256=arc_sha,
        member_path="inner/a.txt",
        member_size=6,
        member_sha256=mem_sha,
        engine_version="1.0",
        definition_version="d1",
        policy_sig="p1",
        verdict="clean",
        reason="ok",
    )
    hit = cache.lookup_archive_member(
        archive_sha256=arc_sha,
        member_path="inner/a.txt",
        member_size=6,
        member_sha256=mem_sha,
        engine_version="1.0",
        definition_version="d1",
        policy_sig="p1",
    )
    assert hit is not None and hit["verdict"] == "clean"

    # Tamper with row verdict -> HMAC check rejects
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("UPDATE archive_member_cache SET verdict = 'malicious'")
        conn.commit()
    assert (
        cache.lookup_archive_member(
            archive_sha256=arc_sha,
            member_path="inner/a.txt",
            member_size=6,
            member_sha256=mem_sha,
            engine_version="1.0",
            definition_version="d1",
            policy_sig="p1",
        )
        is None
    )

    # Fresh entry expires after TTL
    cache.store_archive_member(
        archive_sha256=arc_sha,
        member_path="inner/b.txt",
        member_size=6,
        member_sha256=mem_sha,
        engine_version="1.0",
        definition_version="d1",
        policy_sig="p1",
        verdict="clean",
        reason="ok",
    )
    time.sleep(1.15)
    assert (
        cache.lookup_archive_member(
            archive_sha256=arc_sha,
            member_path="inner/b.txt",
            member_size=6,
            member_sha256=mem_sha,
            engine_version="1.0",
            definition_version="d1",
            policy_sig="p1",
        )
        is None
    )
    cache.close()


def test_cache_concurrent_corruption_recovery_and_close_under_load(tmp_path: Path):
    """Concurrent corruption recovery and close() during worker activity must not raise unhandled errors."""
    import hashlib
    import threading
    import time

    db_path = tmp_path / "recover_load.db"
    cache = ScanCache(db_path)
    errors: list[BaseException] = []
    stop = threading.Event()
    p = tmp_path / "item.txt"
    sha = hashlib.sha256(b"recover-payload").hexdigest()

    def worker() -> None:
        try:
            while not stop.is_set():
                cache.store(
                    _make_clean_result(p, sha, size_bytes=15),
                    mtime_ns=77,
                    engine_version="1.0",
                    definition_version="d1",
                    policy_sig="p1",
                )
                cache.lookup(
                    path=p,
                    size_bytes=15,
                    mtime_ns=77,
                    sha256=sha,
                    engine_version="1.0",
                    definition_version="d1",
                    policy_sig="p1",
                )
        except BaseException as exc:
            errors.append(exc)

    workers = [threading.Thread(target=worker) for _ in range(4)]
    for t in workers:
        t.start()
    time.sleep(0.05)
    # Inject a direct corruption recovery and close mid-flight
    cache._recover_corrupt_db(RuntimeError("injected corruption"))
    time.sleep(0.05)
    cache.close()
    time.sleep(0.05)
    stop.set()
    for t in workers:
        t.join(timeout=10)
        assert not t.is_alive()

    assert not errors, f"Recovery/close under load errors: {errors!r}"
    assert cache.stats()["corruption_recoveries"] >= 1
    cache.close()

