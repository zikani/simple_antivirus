"""Regression tests for Patches 01, 07, and UI honest health reporting."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from sentinel.core.realtime import (
    PersistentRecoveryStore,
    ProtectionHealth,
    RealTimeProtection,
    StartupReconcileStatus,
)


def test_recovery_database_and_sqlite_sidecars_are_ignored_by_watcher(tmp_path: Path) -> None:
    recovery_db = tmp_path / "rt_recovery.db"
    rt = RealTimeProtection(
        queue_maxsize=8,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=recovery_db,
    )
    try:
        artifacts = (
            recovery_db,
            Path(f"{recovery_db}-journal"),
            Path(f"{recovery_db}-wal"),
            Path(f"{recovery_db}-shm"),
        )
        for artifact in artifacts:
            assert rt._is_internal_sentinel_artifact(artifact), str(artifact)
            before = rt._event_queue.qsize()
            rt._handle_file_event(artifact, "modified")
            assert rt._event_queue.qsize() == before
        assert rt._recovery_store.counts()["pending"] == 0
    finally:
        rt.disable()


def test_persistent_recovery_large_dir_bounded_batches_and_restart(tmp_path: Path) -> None:
    recovery_db = tmp_path / "rt_recovery.db"
    large_dir = tmp_path / "large_burst"
    large_dir.mkdir()
    for i in range(320):
        (large_dir / f"file_{i:04d}.txt").write_text(f"benign payload {i}")

    rt1 = RealTimeProtection(
        queue_maxsize=8,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=recovery_db,
    )
    assert rt1.enable() is True
    # Stop the background worker so manual reconcile_dirty_directories() calls
    # below are deterministic and not raced by automatic recovery draining.
    rt1._stop_worker()
    try:
        # Simulate overflow persistence into recovery store directly
        rt1._recovery_store.enqueue_directory(large_dir, reason="simulated_queue_full")
        rt1._unrecovered_drops = 1
        rt1._update_health()
        assert rt1.get_health()["state"] == ProtectionHealth.DEGRADED.value
        assert rt1.get_health()["pending_recovery_jobs"] == 1

        # Process bounded first batch of 100 files before draining remainder
        processed_1 = rt1.reconcile_dirty_directories(max_files_per_dir=100)
        assert 1 <= processed_1 <= 100
        # Still incomplete -> must remain DEGRADED
        assert rt1.get_health()["pending_recovery_jobs"] == 1
        assert rt1.get_health()["state"] == ProtectionHealth.DEGRADED.value
    finally:
        assert rt1.disable() is True

    # Simulate fresh process restart loading persisted recovery DB
    rt2 = RealTimeProtection(
        queue_maxsize=8,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=recovery_db,
    )
    assert rt2.enable() is True
    rt2._stop_worker()
    try:
        health_after_restart = rt2.get_health()
        assert health_after_restart["pending_recovery_jobs"] == 1
        assert health_after_restart["state"] == ProtectionHealth.DEGRADED.value

        # Drain remaining batches with bounded 150-file ceiling per pass
        batch_counts: list[int] = []
        while rt2.get_health()["pending_recovery_jobs"] > 0:
            n = rt2.reconcile_dirty_directories(max_files_per_dir=150)
            assert n <= 150
            batch_counts.append(n)
            if len(batch_counts) > 10:
                break
        assert sum(batch_counts) > 0
        # Restart the worker so health reports ACTIVE (a dead worker is DEGRADED)
        rt2._start_worker()
        deadline = time.monotonic() + 2.0
        while not (rt2._worker_thread and rt2._worker_thread.is_alive()) and time.monotonic() < deadline:
            time.sleep(0.01)
        # The watchdog may have logged a transient restart while the worker was stopped
        rt2._monitoring_errors = 0
        rt2._last_error = None
        rt2._update_health()
        final_health = rt2.get_health()
        assert final_health["pending_recovery_jobs"] == 0
        assert final_health["state"] == ProtectionHealth.ACTIVE.value
    finally:
        assert rt2.disable() is True


def test_recovery_generation_invalidation_fences_stale_jobs(tmp_path: Path) -> None:
    recovery_db = tmp_path / "gen_recovery.db"
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    for i in range(15):
        (work_dir / f"item_{i:02d}.txt").write_text("clean")

    store = PersistentRecoveryStore(recovery_db)
    gen1 = store.get_generation()
    store.enqueue_directory(work_dir, reason="overflow")

    # Advancing generation invalidates stale generation cursor and resets active job cleanly
    gen2 = store.increment_generation(reset_active_jobs=True)
    assert gen2 == gen1 + 1

    # Stale worker trying to commit gen1 cursor must be rejected by fencing check
    committed_stale = store.advance_job(
        str(work_dir),
        expected_generation=gen1,
        cursor_name="item_99.txt",
        files_delta=15,
        completed=True,
    )
    assert committed_stale is False
    assert store.counts()["pending"] == 1

    committed_fresh = store.advance_job(
        str(work_dir),
        expected_generation=gen2,
        cursor_name="item_99.txt",
        files_delta=15,
        completed=True,
    )
    assert committed_fresh is True
    assert store.counts()["pending"] == 0


def test_coverage_failed_roots_startup_reconcile_and_honest_ui(tmp_path: Path, status_page) -> None:
    rt = RealTimeProtection(
        queue_maxsize=64,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=tmp_path / "cov.db",
    )
    assert rt.enable() is True
    try:
        good_dir = tmp_path / "good"
        good_dir.mkdir()
        (good_dir / "a.txt").write_text("clean")
        assert rt.add_watch_path(good_dir) is True

        missing_dir = tmp_path / "does_not_exist"
        assert rt.add_watch_path(missing_dir) is False
        h = rt.get_health()
        assert str(missing_dir) in h["failed_roots"]
        assert 0.0 < h["coverage_ratio"] < 1.0
        assert h["state"] == ProtectionHealth.DEGRADED.value

        # Symlinked watch root also fails honestly
        if sys.platform != "win32":
            link_dir = tmp_path / "symlink_dir"
            link_dir.symlink_to(good_dir)
            assert rt.add_watch_path(link_dir) is False
            assert rt.get_health()["failed_roots"].get(str(link_dir)) == "symlink_rejected"

        # Startup reconciliation states PARTIAL when max_files bound is reached
        for i in range(10):
            (good_dir / f"recent_{i}.txt").write_text("ok")
        scanned = rt.reconcile_startup(max_files=3, recent_seconds=60.0, dirs=[good_dir])
        assert scanned == 3
        assert rt.get_health()["startup_reconcile_status"] == StartupReconcileStatus.PARTIAL.value

        # Tamper issues force DEGRADED and reflect honestly in UI StatusPage
        rt.set_tamper_issues(["audit_log: hash chain broken"])
        h2 = rt.get_health()
        assert h2["state"] == ProtectionHealth.DEGRADED.value

        orig_rt = status_page.main_window.realtime
        status_page.main_window.realtime = rt
        try:
            status_page._update_protection_state()
            assert status_page.hero_title.text() == "Protection health degraded"
            assert "protected" not in status_page.hero_title.text().lower()
        finally:
            status_page.main_window.realtime = orig_rt
    finally:
        rt.disable()
