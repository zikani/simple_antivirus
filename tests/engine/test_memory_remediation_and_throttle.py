"""Tests for M9 live process memory scanning, §15.1 background priority throttling, and §10 formal remediation."""

from __future__ import annotations

import ctypes
import os
import sys
import types
from pathlib import Path

from sentinel.core.constants import EICAR_STRING
from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import FileOutcome, InspectionCompleteness, Verdict
from sentinel.engine.response import (
    AutomaticDisinfectionRemediation,
    RecoverableQuarantineService,
    RemediationActionType,
    RemediationCoordinator,
    RemediationRisk,
    ResponseAuditLog,
)
from sentinel.engine.scanning.memory_scanner import (
    ProcessMemoryRegion,
    ProcessMemorySnapshot,
)
from sentinel.engine.scanning.workers import (
    apply_background_priority,
    run_async_batch_pipeline,
)


def test_scan_process_memory_clean_detected_and_fail_closed_incomplete() -> None:
    engine = SentinelEngine.default()
    try:
        # 1) Benign memory regions -> CLEAN + COMPLETE
        clean_snap = ProcessMemorySnapshot(
            pid=4242,
            regions=(
                ProcessMemoryRegion(0x100000, 128, "rw-p", "[heap]", b"harmless config data" * 4),
            ),
            truncated_by_limits=False,
            inaccessible_regions=0,
        )
        res_clean = engine.scan_process_memory(
            4242,
            region_reader=lambda *_args: clean_snap,
        )
        assert res_clean.status == FileOutcome.CLEAN
        assert res_clean.verdict == Verdict.CLEAN
        assert res_clean.inspection_complete is True
        assert res_clean.completeness == InspectionCompleteness.COMPLETE
        assert res_clean.regions_scanned == 1

        # 2) Injected EICAR payload -> TEST_ARTIFACT
        eicar_snap = ProcessMemorySnapshot(
            pid=4242,
            regions=(
                ProcessMemoryRegion(0x200000, len(EICAR_STRING), "rwxp", "[anon]", EICAR_STRING),
            ),
            truncated_by_limits=False,
            inaccessible_regions=0,
        )
        res_eicar = engine.scan_process_memory(
            4242,
            region_reader=lambda *_args: eicar_snap,
        )
        assert res_eicar.status == FileOutcome.TEST_ARTIFACT
        assert res_eicar.verdict == Verdict.TEST_ARTIFACT
        assert len(res_eicar.evidence) >= 1

        # 3) Partial unreadable/truncated process memory with no hits -> NEVER CLEAN
        partial_snap = ProcessMemorySnapshot(
            pid=4242,
            regions=(
                ProcessMemoryRegion(0x100000, 32, "rw-p", "[heap]", b"ordinary bytes"),
                ProcessMemoryRegion(0x300000, 4096, "--p", "[guard]", None, inaccessible_reason="EACCES"),
            ),
            truncated_by_limits=True,
            inaccessible_regions=1,
        )
        res_partial = engine.scan_process_memory(
            4242,
            region_reader=lambda *_args: partial_snap,
        )
        assert res_partial.status != FileOutcome.CLEAN
        assert res_partial.verdict == Verdict.UNKNOWN
        assert res_partial.inspection_complete is False
        assert res_partial.completeness == InspectionCompleteness.PARTIAL
        assert res_partial.regions_inaccessible == 1

        # 4) Invalid PID fails closed
        res_bad_pid = engine.scan_process_memory(-1)
        assert res_bad_pid.status == FileOutcome.ERROR
        assert res_bad_pid.verdict == Verdict.UNKNOWN
        assert res_bad_pid.inspection_complete is False

        # 5) Bounded smoke check against current process on Linux/Windows
        res_self = engine.scan_process_memory(
            os.getpid(),
            max_regions=4,
            max_bytes_per_region=8192,
            total_max_bytes=32768,
        )
        assert res_self.pid == os.getpid()
        assert res_self.regions_scanned >= 1 or res_self.regions_inaccessible >= 1
    finally:
        engine.shutdown()


def test_background_priority_throttling_restores_and_supports_win32(monkeypatch) -> None:
    calls: list[tuple[int, int]] = []

    class _FakeKernel32:
        def GetCurrentThread(self) -> int:
            return 99

        def SetThreadPriority(self, hthread: int, priority: int) -> int:
            calls.append((hthread, priority))
            return 1

    fake_windll = types.SimpleNamespace(kernel32=_FakeKernel32())
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "windll", fake_windll, raising=False)

    with apply_background_priority(True) as mode:
        assert mode == "windows_thread_background_mode"
    assert calls == [(99, 0x00010000), (99, 0x00020000)]

    # Pipeline executes cleanly under low_priority=True
    results = list(
        run_async_batch_pipeline(
            [1, 2, 3, 4],
            lambda x: x * 2,
            lambda y: y + 1,
            max_workers=2,
            batch_size=2,
            low_priority=True,
        )
    )
    assert sorted(results) == [3, 5, 7, 9]


def test_formal_remediation_interface_plan_execute_rollback_and_deferral(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    audit_db = tmp_path / "audit.db"
    svc = RecoverableQuarantineService(vault)
    audit = ResponseAuditLog(audit_db)
    coord = RemediationCoordinator(svc, audit_log=audit)

    sample = tmp_path / "malicious_sample.txt"
    sample.write_bytes(EICAR_STRING)

    # 1) Quarantine plan + execute + rollback
    q_plan = coord.plan(
        RemediationActionType.QUARANTINE,
        sample,
        verdict="test_artifact",
        reason="EICAR test",
        authorized=True,
    )
    assert q_plan.reversible is True
    assert q_plan.risk == RemediationRisk.MEDIUM
    assert q_plan.prerequisites.requires_backup_snapshot is True

    q_out = coord.execute(q_plan)
    assert q_out.success is True
    assert q_out.entry_id is not None
    assert not sample.exists()

    rb_out = coord.rollback(q_out)
    assert rb_out.success is True
    assert rb_out.rolled_back is True
    assert sample.exists()
    assert sample.read_bytes() == EICAR_STRING

    # 2) Permanent delete requires explicit authorization before running
    q_out2 = coord.execute(q_plan)
    assert q_out2.success is True
    assert q_out2.entry_id is not None

    del_unauth = coord.plan(
        RemediationActionType.DELETE_PERMANENT,
        sample,
        authorized=False,
        entry_id=q_out2.entry_id,
    )
    assert del_unauth.reversible is False
    assert del_unauth.risk == RemediationRisk.CRITICAL
    del_blocked = coord.execute(del_unauth)
    assert del_blocked.executed is False
    assert del_blocked.success is False

    del_auth = coord.plan(
        RemediationActionType.DELETE_PERMANENT,
        sample,
        authorized=True,
        entry_id=q_out2.entry_id,
    )
    del_ok = coord.execute(del_auth)
    assert del_ok.success is True
    assert coord.rollback(del_ok).success is False

    # 3) Automatic disinfection explicitly deferred & fail-closed
    dis_plan = coord.plan(RemediationActionType.AUTOMATIC_DISINFECTION, sample, authorized=True)
    assert dis_plan.supported is False
    assert "deferred" in (dis_plan.unsupported_reason or "").lower()
    dis_out = coord.execute(dis_plan)
    assert dis_out.executed is False
    assert dis_out.success is False
    assert AutomaticDisinfectionRemediation.UNSUPPORTED_REASON == dis_plan.unsupported_reason
    assert len(audit.list_recent(limit=20)) >= 4
