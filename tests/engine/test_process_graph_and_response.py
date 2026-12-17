"""Tests for generation-safe ProcessGraph, default_image_identity_resolver, UnifiedResponseCoordinator, and IncidentTimeline."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from sentinel.core.constants import EICAR_STRING
from sentinel.engine.integrations.event_normalizer import IdentityConfidence
from sentinel.engine.integrations.incident_timeline import (
    IncidentTimeline,
    ResponseStage,
    UnifiedResponseCoordinator,
)
from sentinel.engine.integrations.process_graph import (
    ProcessGraph,
    default_image_identity_resolver,
)
from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    Verdict,
)
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import RecoverableQuarantineService
from sentinel.engine.response.remediation import RemediationCoordinator


def test_process_graph_generation_safety_lineage_and_exit_isolation() -> None:
    graph = ProcessGraph(max_exited=4)
    parent = graph.record_create(
        process_id=100,
        create_time_100ns=10_000,
        image_path=r"C:\Windows\System32\services.exe",
        identity_confidence=IdentityConfidence.KERNEL_VERIFIED,
    )
    child_gen1 = graph.record_create(
        process_id=500,
        create_time_100ns=20_000,
        image_path=r"C:\Temp\dropper_v1.exe",
        parent_process_id=100,
        parent_create_time_100ns=10_000,
        identity_confidence=IdentityConfidence.KERNEL_VERIFIED,
    )
    assert child_gen1.parent_create_time_100ns == parent.create_time_100ns
    assert graph.get_by_generation(100, 10_000).children[0] == (500, 20_000)  # type: ignore[union-attr]

    assert graph.attach_image_load(process_id=500, create_time_100ns=20_000, image_path="evil.dll") is not None
    assert graph.attach_file_event(process_id=500, create_time_100ns=20_000, path="C:\\Temp\\payload.bin") is not None
    assert graph.attach_registry_event(process_id=500, create_time_100ns=20_000, key_path="HKCU\\Run") is not None
    assert graph.attach_network_event(process_id=500, create_time_100ns=20_000, endpoint="198.51.100.2:443") is not None

    # PID reuse with new create_time_100ns retires old generation safely
    child_gen2 = graph.record_create(
        process_id=500,
        create_time_100ns=99_000,
        image_path=r"C:\Windows\System32\notepad.exe",
        parent_process_id=100,
        identity_confidence=IdentityConfidence.KERNEL_VERIFIED,
    )
    assert graph.get_active(500) == child_gen2
    old_node = graph.get_by_generation(500, 20_000)
    assert old_node is not None
    assert old_node.exited is True

    # Stale exit for old generation must NOT terminate active generation
    assert graph.record_exit(process_id=500, create_time_100ns=20_000) is False
    assert graph.get_active(500) == child_gen2

    # Stale file event for old generation must be dropped
    assert graph.attach_file_event(process_id=500, create_time_100ns=20_000, path="stale.txt") is None

    assert len(graph.active_snapshot()) == 2
    assert len(graph.exited_snapshot()) == 1
    assert [n.generation_key for n in graph.lineage(500, 99_000)] == [(500, 99_000), (100, 10_000)]

    # No command-line field stored in serialized ProcessNode
    exported = child_gen2.to_dict()
    assert "command_line" not in exported
    assert "cmdline" not in exported


def test_image_identity_resolver_handles_live_and_protected_processes() -> None:
    current_meta = default_image_identity_resolver(os.getpid())
    if sys.platform.startswith("linux"):
        assert current_meta.identity_confidence == IdentityConfidence.OS_VERIFIED
        assert current_meta.image_path != "unknown"
        assert len(current_meta.sha256) == 64

    bad_meta = default_image_identity_resolver(999_999_999)
    assert bad_meta.identity_confidence in (
        IdentityConfidence.PROTECTED_INACCESSIBLE,
        IdentityConfidence.UNKNOWN,
    )


def test_unified_response_coordinator_gates_and_timeline(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    audit = ResponseAuditLog(tmp_path / "audit.db")
    q_svc = RecoverableQuarantineService(vault)
    rem_coord = RemediationCoordinator(q_svc, audit_log=audit)
    timeline = IncidentTimeline(max_entries=16)

    resp = UnifiedResponseCoordinator(
        timeline=timeline,
        remediation_coordinator=rem_coord,
        enforce_mode=False,
        auto_quarantine_malicious=True,
        rate_limit_window_seconds=2.0,
    )

    # 1) Suspicious weak signal never auto-quarantines
    weak_file = tmp_path / "weak.bin"
    weak_file.write_bytes(b"ordinary")
    weak_res = FileScanResult(
        path=weak_file,
        status=FileOutcome.SUSPICIOUS,
        verdict=Verdict.SUSPICIOUS,
        reason="Heuristic anomaly only",
        evidence=[
            DetectionEvidence(
                engine="heuristic",
                engine_version="1.0",
                identifier="H-1",
                category="heuristic",
                strength=EvidenceStrength.WEAK_CONTEXT,
                description="Weak signal",
            )
        ],
    )
    d_weak = resp.handle_file_verdict(weak_res, process_generation=(100, 1))
    assert d_weak.stage == ResponseStage.RECOMMEND
    assert d_weak.action_executed is False
    assert weak_file.exists()

    # 2) Strong malicious evidence fails closed when TOCTOU revalidation is False
    bad_file = tmp_path / "evil.bin"
    bad_file.write_bytes(EICAR_STRING + b"malware-payload")
    mal_res = FileScanResult(
        path=bad_file,
        status=FileOutcome.MALICIOUS,
        verdict=Verdict.MALICIOUS,
        reason="Verified trojan signature",
        evidence=[
            DetectionEvidence(
                engine="hash_engine",
                engine_version="1.0",
                identifier="SHA-1",
                category="known_malware_hash",
                strength=EvidenceStrength.DEFINITIVE,
                description="Confirmed SHA-256 match",
            )
        ],
    )
    d_toctou = resp.handle_file_verdict(mal_res, identity_revalidated=False)
    assert d_toctou.stage == ResponseStage.ALERT
    assert d_toctou.action_executed is False
    assert bad_file.exists()

    # 3) Verified auto-quarantine executes when identity_revalidated=True and strong evidence exists
    time.sleep(0.01)
    resp2 = UnifiedResponseCoordinator(
        timeline=timeline,
        remediation_coordinator=rem_coord,
        enforce_mode=True,
        auto_quarantine_malicious=True,
        rate_limit_window_seconds=2.0,
    )
    d_quar = resp2.handle_file_verdict(mal_res, identity_revalidated=True)
    assert d_quar.stage == ResponseStage.CONTAIN_QUARANTINE
    assert d_quar.action_executed is True
    assert d_quar.remediation_entry_id is not None
    assert not bad_file.exists()

    # Duplicate call within rate limit window is deduplicated
    d_dup = resp2.handle_file_verdict(mal_res, identity_revalidated=True)
    assert d_dup.deduplicated is True

    exported = timeline.export(limit=10)
    assert exported["summary"]["total_recorded"] == 4
    assert len(exported["events"]) == 4
    assert InspectionCompleteness.COMPLETE.value == "complete"
