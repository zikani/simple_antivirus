"""Phase 3 Wave 2 verification tests (§20.4, §20.5, §20.6).

Covers locally verifiable non-enforcement contracts:
- Detector/plugin inventory metadata, trust tiers, budgets, and isolation boundaries
- Shared scan entry-point authority (CLI, service, core scanner, realtime)
- Narrow registry protection threat model and audit-only defaults
- ProcessGraph PID reuse, stale exit rejection, out-of-order/mismatched events, and inaccessible identity
- Real-time burst churn overflow accounting, persistent recovery DB replay, and startup reconciliation
- Reproducible CycloneDX 1.5 SBOM + deterministic SHA-256 checksum manifest
- Benchmark performance budget evaluation thresholds
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.event_normalizer import IdentityConfidence
from sentinel.engine.integrations.process_graph import (
    ProcessGraph,
    default_image_identity_resolver,
)
from sentinel.engine.integrations.registry_policy import get_registry_threat_model
from sentinel.engine.monitoring.realtime_monitor import (
    RealTimeMonitorEngine,
    StartupReconcileStatus,
)
from sentinel.engine.scanning.cache import ScanCache

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def test_detector_inventory_metadata_and_budgets(tmp_path: Path) -> None:
    cache = ScanCache(tmp_path / "cache.db")
    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=cache,
    )
    try:
        inventory = engine.get_detector_inventory()
        assert len(inventory) >= 4
        required_keys = {
            "detector_id",
            "name",
            "version",
            "api_version",
            "trust_level",
            "capabilities",
            "state",
            "loaded_version",
            "isolation_boundary",
            "cancellation_supported",
            "resource_budget",
            "unsupported_semantics",
            "health",
        }
        seen_ids: set[str] = set()
        for entry in inventory:
            assert required_keys.issubset(entry.keys())
            assert entry["detector_id"] not in seen_ids
            seen_ids.add(entry["detector_id"])
            assert entry["cancellation_supported"] is True
            assert entry["isolation_boundary"] in (
                "bounded_daemon_timeout_worker",
                "external_untrusted_bounded_worker",
            )
            budget = entry["resource_budget"]
            assert budget["default_timeout_seconds"] > 0
            assert budget["max_file_size_mb"] > 0
            assert "never_map_to_clean" in entry["unsupported_semantics"]
            assert isinstance(entry["health"], dict)
            assert entry["health"]["detector_id"] == entry["detector_id"]
    finally:
        engine.shutdown()


def test_all_scan_entry_points_share_authoritative_engine_components() -> None:
    cli_src = (PROJECT_ROOT / "sentinel" / "cli" / "main.py").read_text(encoding="utf-8")
    service_src = (PROJECT_ROOT / "sentinel" / "service" / "server.py").read_text(encoding="utf-8")
    scanner_src = (PROJECT_ROOT / "sentinel" / "core" / "scanner.py").read_text(encoding="utf-8")
    realtime_src = (PROJECT_ROOT / "sentinel" / "core" / "realtime.py").read_text(encoding="utf-8")

    # CLI delegates to SentinelEngine + ScanCache
    assert "SentinelEngine" in cli_src
    assert "ScanCache" in cli_src

    # Service delegates buffer scans to authoritative engine instance
    assert "service.engine.scan_buffer(" in service_src

    # Desktop scanner uses SentinelEngine + VerdictPolicy
    assert "SentinelEngine" in scanner_src
    assert "VerdictPolicy.is_action_allowed(" in scanner_src

    # Real-time wrapper delegates file scans to SentinelEngine + VerdictPolicy
    assert "self._engine.scan_file(" in realtime_src
    assert "VerdictPolicy.is_auto_quarantine_allowed(" in realtime_src


def test_registry_threat_model_is_narrow_and_audit_only() -> None:
    tm = get_registry_threat_model()
    assert tm["default_mode"] == "audit_only"
    assert tm["kernel_enforcement_enabled"] is False
    assert tm["broad_system_wide_blocking_permitted"] is False
    assert isinstance(tm["protected_categories"], list)
    assert len(tm["protected_categories"]) >= 3
    for cat in tm["protected_categories"]:
        assert cat["category"]
        assert len(cat["rule_ids"]) >= 1
        assert cat["rationale"]
        assert cat["threat_actor_assumption"]
    assert isinstance(tm["explicit_exclusions"], list)
    assert len(tm["explicit_exclusions"]) >= 2
    assert "disabled" in tm["validation_gate"].lower()


def test_process_graph_pid_reuse_stale_exit_and_inaccessible_identity() -> None:
    graph = ProcessGraph(max_active=64, max_exited=64)

    parent = graph.record_create(
        process_id=100,
        create_time_100ns=1000,
        image_path=r"C:\Windows\System32\services.exe",
        timestamp_utc_ns=1_000_000,
    )
    gen1 = graph.record_create(
        process_id=4200,
        create_time_100ns=2000,
        image_path=r"C:\Windows\System32\svchost.exe",
        parent_process_id=parent.process_id,
        timestamp_utc_ns=2_000_000,
    )
    assert gen1.parent_create_time_100ns == parent.create_time_100ns
    assert graph.attach_image_load(
        process_id=4200,
        create_time_100ns=2000,
        image_path=r"C:\Windows\System32\kernel32.dll",
        timestamp_utc_ns=2_100_000,
    ) is not None
    assert graph.attach_file_event(
        process_id=4200,
        create_time_100ns=2000,
        path=r"C:\Temp\gen1.tmp",
        timestamp_utc_ns=2_200_000,
    ) is not None

    # PID reuse with a newer create_time_100ns retires gen1 without merging histories
    gen2 = graph.record_create(
        process_id=4200,
        create_time_100ns=9000,
        image_path=r"C:\Windows\System32\notepad.exe",
        parent_process_id=parent.process_id,
        parent_create_time_100ns=parent.create_time_100ns,
        timestamp_utc_ns=3_000_000,
    )
    assert gen2.image_loads == ()
    assert gen2.file_events == ()

    old_snapshot = graph.get_by_generation(4200, 2000, include_exited=True)
    assert old_snapshot is not None
    assert old_snapshot.exited is True
    assert old_snapshot.file_events == (r"C:\Temp\gen1.tmp",)

    # Stale exit for old generation must NOT retire gen2
    assert graph.record_exit(process_id=4200, create_time_100ns=2000, timestamp_utc_ns=3_100_000) is False
    active = graph.get_active(4200)
    assert active is not None
    assert active.create_time_100ns == 9000

    # Out-of-order / mismatched generation events must be rejected
    assert graph.attach_image_load(
        process_id=4200,
        create_time_100ns=2000,
        image_path=r"C:\Windows\System32\late.dll",
    ) is None
    assert graph.attach_file_event(
        process_id=4200,
        create_time_100ns=2000,
        path=r"C:\Temp\late.tmp",
    ) is None
    assert graph.attach_image_load(
        process_id=99999,
        create_time_100ns=12345,
        image_path=r"C:\Windows\System32\orphan.dll",
    ) is None

    # Protected/inaccessible process resolves explicitly to PROTECTED_INACCESSIBLE
    with mock.patch.object(Path, "exists", return_value=True), mock.patch.object(
        os, "readlink", side_effect=PermissionError("denied")
    ):
        meta = default_image_identity_resolver(4, "")
    assert meta.identity_confidence == IdentityConfidence.PROTECTED_INACCESSIBLE
    assert meta.signer_status == "protected_inaccessible"
    assert meta.image_path == "unknown"


def test_realtime_burst_churn_overflow_and_restart_recovery(tmp_path: Path) -> None:
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir()
    created_files: list[Path] = []
    for i in range(12):
        fp = watch_dir / f"burst_{i:02d}.txt"
        fp.write_text(f"payload {i}\n", encoding="utf-8")
        created_files.append(fp)

    db_path = tmp_path / "recovery.db"
    scanned_first: list[Path] = []
    monitor1 = RealTimeMonitorEngine(
        recovery_db_path=db_path,
        queue_maxsize=8,
        debounce_seconds=0.0,
        watchdog_interval=60.0,
        startup_reconcile=False,
        behavioral_monitoring=False,
        scan_file=lambda p: scanned_first.append(p) or None,
    )

    # Burst events directly without starting background worker so queue fills deterministically
    for fp in created_files:
        monitor1._handle_file_event(fp, "created")

    health_overflow = monitor1.get_health()
    assert health_overflow["queue_size"] == 8
    assert health_overflow["queue_saturated"] is True
    assert health_overflow["dropped_events"] == 4
    assert health_overflow["unrecovered_drops"] == 4
    assert health_overflow["pending_recovery_jobs"] >= 1
    assert health_overflow["dirty_dirs_pending"] == 1

    # Simulate service restart using the same persistent recovery DB
    scanned_after_restart: list[Path] = []
    monitor2 = RealTimeMonitorEngine(
        recovery_db_path=db_path,
        queue_maxsize=8,
        debounce_seconds=0.0,
        watchdog_interval=60.0,
        startup_reconcile=False,
        behavioral_monitoring=False,
        scan_file=lambda p: scanned_after_restart.append(p) or None,
    )
    assert monitor2.get_health()["pending_recovery_jobs"] >= 1

    recovered = monitor2.reconcile_dirty_directories(max_files_per_dir=64)
    assert recovered == 12
    assert len(scanned_after_restart) == 12
    assert monitor2.get_health()["pending_recovery_jobs"] == 0
    assert monitor2.get_health()["completed_recovery_jobs"] >= 1

    # Verify startup reconciliation also handles sustained directory pass cleanly
    scanned_startup: list[Path] = []
    monitor3 = RealTimeMonitorEngine(
        recovery_db_path=tmp_path / "recovery_startup.db",
        queue_maxsize=8,
        debounce_seconds=0.0,
        watchdog_interval=60.0,
        startup_reconcile=False,
        behavioral_monitoring=False,
        scan_file=lambda p: scanned_startup.append(p) or None,
    )
    count = monitor3.reconcile_startup(max_files=50, recent_seconds=3600.0, dirs=[watch_dir])
    assert count == 12
    assert len(scanned_startup) == 12
    assert monitor3.get_health()["startup_reconcile_status"] == StartupReconcileStatus.COMPLETED.value


def test_sbom_and_deterministic_checksum_manifest(tmp_path: Path) -> None:
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    from scripts import generate_sbom

    sbom_path = tmp_path / "sbom.json"
    chk_path = tmp_path / "checksums.json"
    rc = generate_sbom.main(["--output", str(sbom_path), "--checksums", str(chk_path)])
    assert rc == 0

    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert len(sbom["components"]) >= 1

    manifest_a = json.loads(chk_path.read_text(encoding="utf-8"))
    manifest_b = generate_sbom.generate_checksum_manifest(sbom_path=sbom_path)
    assert manifest_a == manifest_b
    assert manifest_a["algorithm"] == "sha256"
    artifact_names = {entry["path"] for entry in manifest_a["artifacts"]}
    assert "sbom.json" in artifact_names
    assert "data/signatures.json" in artifact_names
    for entry in manifest_a["artifacts"]:
        assert len(entry["sha256"]) == 64
        assert entry["size_bytes"] > 0


def test_benchmark_budget_evaluation_pass_and_fail() -> None:
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))
    from scripts.benchmark_engine import evaluate_performance_budgets

    passing = evaluate_performance_budgets(
        {
            "cold_seconds": 1.2,
            "warm_seconds": 0.2,
            "cold_files_per_sec": 50.0,
            "warm_files_per_sec": 200.0,
            "peak_memory_cold_kb": 16384.0,
            "peak_memory_warm_kb": 8192.0,
            "incomplete_count": 0,
        }
    )
    assert passing["passed"] is True
    assert passing["violations"] == []

    failing = evaluate_performance_budgets(
        {
            "cold_seconds": 99.0,
            "warm_seconds": 12.0,
            "cold_files_per_sec": 0.5,
            "warm_files_per_sec": 1.0,
            "peak_memory_cold_kb": 999999.0,
            "peak_memory_warm_kb": 500000.0,
            "incomplete_count": 2,
        }
    )
    assert failing["passed"] is False
    assert len(failing["violations"]) == 7
