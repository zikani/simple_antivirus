"""Integration tests for debounced RealTimeProtection and scan benchmark budgets."""

from __future__ import annotations

import queue
import time
from pathlib import Path

from sentinel.core.constants import EICAR_STRING
from sentinel.core.models import ThreatType
from sentinel.core.realtime import RealTimeProtection
from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import ScanRequest
from sentinel.engine.scanning.cache import ScanCache


def test_realtime_debouncing_queue_overflow_and_clean_shutdown(tmp_path: Path):
    rt = RealTimeProtection(
        queue_maxsize=8,
        debounce_seconds=0.3,
        startup_reconcile=False,
        recovery_db_path=tmp_path / "rt_recovery.db",
    )
    assert rt.enable() is True
    try:
        assert rt.add_watch_path(tmp_path) is True
        assert tmp_path in rt.get_watched_paths()

        # Rapid repeated events for the same file coalesce under debounce window
        target = tmp_path / "rapid.txt"
        target.write_text("chunk1")
        for _ in range(10):
            rt._handle_file_event(target, "modified")
        assert rt._event_queue.qsize() <= 2

        # Queue overflow increments dropped_events without raising or blocking
        for idx in range(25):
            p = tmp_path / f"burst_{idx}.txt"
            rt._handle_file_event(p, "created")
        stats = rt.get_statistics()
        assert stats["dropped_events"] > 0

        # Remove watch path actually removes handle
        assert rt.remove_watch_path(tmp_path) is True
        assert tmp_path not in rt.get_watched_paths()
    finally:
        assert rt.disable() is True
        assert rt.is_enabled() is False


def test_realtime_skips_deleted_file_and_detects_eicar(tmp_path: Path):
    rt = RealTimeProtection()
    ghost = tmp_path / "deleted_before_scan.exe"
    assert rt.scan_file_now(ghost) is None

    eicar = tmp_path / "live_eicar.txt"
    eicar.write_bytes(EICAR_STRING)
    hit = rt.scan_file_now(eicar)
    assert hit is not None
    assert hit.threat_type == ThreatType.TEST


def test_streaming_scan_throughput_benchmark(tmp_path: Path):
    """Benchmark scanning 300 small files with bounded workers and verify fast warm-cache repeat."""
    for i in range(300):
        (tmp_path / f"doc_{i}.txt").write_text(f"Sentinel benchmark content #{i}")

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )

    t0 = time.perf_counter()
    cold_res = engine.scan(ScanRequest(target=tmp_path, max_workers=4, use_cache=True))
    cold_secs = time.perf_counter() - t0
    assert cold_res.summary.clean == 300
    assert cold_secs < 10.0

    t1 = time.perf_counter()
    warm_res = engine.scan(ScanRequest(target=tmp_path, max_workers=4, use_cache=True))
    warm_secs = time.perf_counter() - t1
    assert warm_res.summary.cached_hits == 300
    assert warm_res.summary.clean == 300
    assert warm_secs < 10.0
