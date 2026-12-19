"""Phase 3-6 contract & hardening tests from docs/FILE_BY_FILE_COMPETITIVE_REVIEW.md.

Covers:
- Phase 3: File-system minifilter operation contract matrix (engine, REST, CLI).
- Phase 4: Process reputation (never trusting basename alone) & incomplete memory scan timeline correlation.
- Phase 5: WFP flow-to-process-generation attribution, loopback exemption, and weak-attribution non-blocking guard.
- Phase 6: YARA namespaced multi-source loading and structured failed-rule accounting.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from sentinel.cli.main import main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.yara_engine import YARA_AVAILABLE, YaraDetector
from sentinel.engine.integrations.filesystem_policy import (
    FILESYSTEM_OPERATION_CONTRACTS,
    FilesystemOperation,
    get_filesystem_operation_contracts,
)
from sentinel.engine.integrations.event_normalizer import IdentityConfidence
from sentinel.engine.integrations.process_graph import (
    ProcessGraph,
    ProcessNode,
    evaluate_process_reputation,
)
from sentinel.engine.integrations.windows_service import WFPNetworkMonitorBridge
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import FileOutcome, Verdict
from sentinel.engine.scanning.memory_scanner import (
    ProcessMemoryRegion,
    ProcessMemorySnapshot,
)
from sentinel.service.server import SentinelLocalService


def test_phase3_filesystem_operation_contracts_engine_rest_cli(tmp_path: Path, capsys) -> None:
    expected_ops = {op.value for op in FilesystemOperation}
    assert expected_ops == {
        "create",
        "write",
        "set_information",
        "rename",
        "delete",
        "cleanup",
        "image_exec",
    }

    rows = get_filesystem_operation_contracts()
    assert len(rows) == len(FILESYSTEM_OPERATION_CONTRACTS) == 7
    assert {r["operation"] for r in rows} == expected_ops
    for row in rows:
        assert row["default_mode"] == "audit_only"
        assert row["callback_validation_status"] == "implemented_not_validated"
        assert row["irql_limit"] in {"APC_LEVEL", "PASSIVE_LEVEL"}
        assert row["irp_major_function"]
        assert row["pre_post_callbacks"]
        assert row["paging_io_behavior"]
        assert row["reparse_and_ads_policy"]
        assert row["timeout_fallback"]
        assert row["toctou_mitigation"]

    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    assert engine.get_filesystem_operation_contracts() == rows

    service = SentinelLocalService(
        host="127.0.0.1",
        port=0,
        engine=engine,
        vault_dir=tmp_path / "vault",
    )
    service.start()
    try:
        base_url = f"http://127.0.0.1:{service.port}"
        try:
            urllib.request.urlopen(f"{base_url}/api/v1/filesystem/contracts", timeout=5)  # nosec B310
            raise AssertionError("Expected HTTP 401 without auth token")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401

        req = urllib.request.Request(  # nosec B310
            f"{base_url}/api/v1/filesystem/contracts",
            headers={"Authorization": f"Bearer {service.auth_token}"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310
            data = json.loads(resp.read().decode("utf-8"))
        assert data["count"] == 7
        assert {c["operation"] for c in data["contracts"]} == expected_ops
    finally:
        service.stop()

    assert cli_main(["protection", "fs-contracts", "--json"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["count"] == 7
    assert {c["operation"] for c in cli_out["contracts"]} == expected_ops


def test_phase4_process_reputation_and_memory_scan_timeline(tmp_path: Path) -> None:
    graph = ProcessGraph()

    # 1. Spoofed svchost.exe in Temp must never be trusted
    spoof_node = ProcessNode(
        process_id=4100,
        create_time_100ns=133700000000000001,
        parent_process_id=100,
        parent_create_time_100ns=None,
        image_path=r"C:\Temp\svchost.exe",
        first_seen_utc_ns=1_000,
        last_seen_utc_ns=1_000,
        signer_status="unsigned",
        sha256="a" * 64,
        identity_confidence=IdentityConfidence.OS_VERIFIED,
    )
    spoof_rep = evaluate_process_reputation(spoof_node, policy_provenance="test-policy")
    assert spoof_rep.trust_tier == "untrusted_protected_path"
    assert spoof_rep.attribution_strong is False
    assert spoof_rep.score < 50
    assert "protected_basename_outside_trusted_path" in spoof_rep.reasons
    assert "protected_basename_unverified_signer" in spoof_rep.reasons

    # 2. Unsigned TrustedInstaller.exe inside servicing path must still be rejected
    unsigned_ti = ProcessNode(
        process_id=4101,
        create_time_100ns=133700000000000002,
        parent_process_id=100,
        parent_create_time_100ns=None,
        image_path=r"C:\Windows\servicing\TrustedInstaller.exe",
        first_seen_utc_ns=2_000,
        last_seen_utc_ns=2_000,
        signer_status="unsigned",
        sha256="b" * 64,
        identity_confidence=IdentityConfidence.OS_VERIFIED,
    )
    unsigned_rep = evaluate_process_reputation(unsigned_ti)
    assert unsigned_rep.trust_tier == "untrusted_protected_path"
    assert unsigned_rep.attribution_strong is False

    # 3. Signed & verified system binary under canonical System32 path with benign parent
    parent_node = graph.record_create(
        process_id=1200,
        create_time_100ns=133700000000000000,
        parent_process_id=4,
        image_path=r"C:\Windows\System32\wininit.exe",
        timestamp_utc_ns=500,
        signer_status="signed_verified",
        signer_name="Microsoft Windows",
        sha256="c" * 64,
        identity_confidence=IdentityConfidence.KERNEL_VERIFIED,
    )
    assert parent_node.process_id == 1200
    child_node = graph.record_create(
        process_id=1204,
        create_time_100ns=133700000000000005,
        parent_process_id=1200,
        parent_create_time_100ns=133700000000000000,
        image_path=r"\\?\C:\Windows\System32\services.exe",
        timestamp_utc_ns=600,
        signer_status="signed_verified",
        signer_name="Microsoft Windows",
        sha256="d" * 64,
        identity_confidence=IdentityConfidence.KERNEL_VERIFIED,
    )
    assert child_node.process_id == 1204
    trusted_rep = graph.evaluate_reputation(1204, 133700000000000005, policy_provenance="test")
    assert trusted_rep is not None
    assert trusted_rep.trust_tier == "trusted_verified"
    assert trusted_rep.attribution_strong is True
    assert trusted_rep.score >= 90
    assert trusted_rep.policy_provenance == "test"
    reputation_dict = trusted_rep.to_dict()
    assert reputation_dict["process_id"] == 1204
    assert reputation_dict["reasons"] == list(trusted_rep.reasons)

    # 4. Script-parent context downgrades otherwise signed binary
    script_parent = ProcessNode(
        process_id=5000,
        create_time_100ns=133700000000000010,
        parent_process_id=4,
        parent_create_time_100ns=None,
        image_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        first_seen_utc_ns=700,
        last_seen_utc_ns=700,
        signer_status="signed_verified",
    )
    spawned = ProcessNode(
        process_id=5001,
        create_time_100ns=133700000000000011,
        parent_process_id=5000,
        parent_create_time_100ns=133700000000000010,
        image_path=r"C:\Windows\System32\svchost.exe",
        first_seen_utc_ns=800,
        last_seen_utc_ns=800,
        signer_status="signed_verified",
        sha256="e" * 64,
        identity_confidence=IdentityConfidence.OS_VERIFIED,
    )
    spawned_rep = evaluate_process_reputation(spawned, parent_node=script_parent)
    assert spawned_rep.trust_tier == "suspicious_context"
    assert "risky_parent_chain" in spawned_rep.reasons

    # 5. Incomplete memory scan (protected/inaccessible region) reports incomplete and records timeline event
    store = DefinitionStore(tmp_path / "mem_defs.db")
    engine = SentinelEngine(definition_store=store)

    def _partial_reader(
        pid: int,
        _max_regions: int,
        _max_bytes_per_region: int,
        _total_max_bytes: int,
        _include_readonly: bool,
    ) -> ProcessMemorySnapshot:
        return ProcessMemorySnapshot(
            pid=pid,
            regions=(
                ProcessMemoryRegion(
                    base_address=0x1000,
                    size_bytes=64,
                    permissions="rw-p",
                    label="heap",
                    data=b"\x00" * 64,
                ),
                ProcessMemoryRegion(
                    base_address=0x2000,
                    size_bytes=64,
                    permissions="r-xp",
                    label="protected",
                    data=None,
                    inaccessible_reason="access_denied",
                ),
            ),
            candidate_regions=2,
            inaccessible_regions=1,
            skipped_protection_regions=1,
            create_time_100ns=133700000000000099,
            process_image=r"C:\Temp\protected_sample.exe",
        )

    mem_res = engine.scan_process_memory(7777, region_reader=_partial_reader)
    assert mem_res.inspection_complete is False
    assert mem_res.verdict == Verdict.UNKNOWN
    assert mem_res.status == FileOutcome.INACCESSIBLE
    assert mem_res.auto_containment_eligible is False

    timeline = engine.get_incident_timeline()
    events = timeline.get("events", []) if isinstance(timeline, dict) else timeline
    mem_events = [ev for ev in events if ev.get("event_type") == "memory_scan"]
    assert len(mem_events) >= 1
    assert mem_events[-1]["reason_code"] == "memory_scan_incomplete"
    assert mem_events[-1]["metadata"]["incomplete"] is True
    assert mem_events[-1]["metadata"]["auto_containment_eligible"] is False


def test_phase5_wfp_attribution_loopback_and_weak_guard(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "wfp_defs.db")
    wfp = WFPNetworkMonitorBridge(definition_store=store)

    # Loopback flagged port must never be auto-blocked even with enforce=True
    lb_dec = wfp.evaluate_connection(
        process_id=2001,
        create_time_100ns=133700000000000100,
        remote_addr="127.0.0.1",
        remote_port=4444,
        attribution_confidence="kernel_verified",
        enforce=True,
        require_strong_attribution=True,
    )
    assert lb_dec.allowed is True
    assert lb_dec.is_loopback is True
    assert lb_dec.block_suppressed_reason == "loopback_exempt_from_block"

    # Weak / inferred attribution must fail open (audit-only) even with enforce=True
    weak_dec = wfp.evaluate_connection(
        process_id=2002,
        create_time_100ns=None,
        remote_addr="198.51.100.10",
        remote_port=4444,
        attribution_confidence="inferred",
        enforce=True,
        require_strong_attribution=True,
    )
    assert weak_dec.allowed is True
    assert weak_dec.block_suppressed_reason == "weak_attribution_non_blocking"

    # Missing create_time_100ns under strict attribution must not block
    no_ct_dec = wfp.evaluate_connection(
        process_id=2003,
        create_time_100ns=None,
        remote_addr="198.51.100.11",
        remote_port=4444,
        attribution_confidence="kernel_verified",
        enforce=True,
        require_strong_attribution=True,
    )
    assert no_ct_dec.allowed is True
    assert no_ct_dec.block_suppressed_reason == "weak_attribution_non_blocking"

    # Strong attribution on external flagged port blocks when not emergency-reverted
    strong_dec = wfp.evaluate_connection(
        process_id=2004,
        create_time_100ns=133700000000000104,
        remote_addr="198.51.100.12",
        remote_port=4444,
        attribution_confidence="kernel_verified",
        enforce=True,
        require_strong_attribution=True,
    )
    assert strong_dec.allowed is False
    assert strong_dec.create_time_100ns == 133700000000000104

    # Emergency revert locks back to audit-only even for strong attribution
    wfp.emergency_revert_audit()
    reverted_dec = wfp.evaluate_connection(
        process_id=2004,
        create_time_100ns=133700000000000104,
        remote_addr="198.51.100.12",
        remote_port=4444,
        attribution_confidence="kernel_verified",
        enforce=True,
        require_strong_attribution=True,
    )
    assert reverted_dec.allowed is True

    st = wfp.status()
    assert st["loopback_permits"] == 1
    assert st["weak_attribution_permits"] == 2
    assert st["connections_blocked"] == 1
    assert st["emergency_reverts"] == 1
    assert st["driver_validated"] is False


def test_phase6_yara_namespaced_loading_and_failed_rule_accounting() -> None:
    if not YARA_AVAILABLE:
        return

    detector = YaraDetector()
    summary = detector.load_namespaced_sources(
        {
            "core_alpha": {
                "good_alpha": (
                    'rule good_alpha { strings: $a = "SENTINEL_ALPHA_TEST" condition: $a }'
                ),
            },
            "community_beta": {
                "broken_beta": "rule broken_beta { condition: undefined_symbol_xyz }",
                "good_beta": (
                    'rule good_beta { strings: $b = "SENTINEL_BETA_TEST" condition: $b }'
                ),
            },
        },
        provenance="unit_test",
    )
    assert summary["status"] == "degraded"
    assert summary["rules_loaded"] == 2
    assert summary["failed_rule_count"] == 1
    assert summary["namespaces_loaded"] == ["community_beta", "core_alpha"]
    assert summary["failed_rules"][0]["rule_name"] == "broken_beta"
    assert summary["failed_rules"][0]["namespace"] == "community_beta"
    assert summary["failed_rules"][0]["source"] == "unit_test:community_beta"
    assert summary["failed_rules"][0]["error"]

    health = detector.health()
    assert health["status"] == "degraded"
    assert health["failed_rule_count"] == 1
    assert health["namespaces_loaded"] == ["community_beta", "core_alpha"]

    # Valid rules across both namespaces still match despite the isolated broken rule
    hits_alpha = detector.scan_buffer(b"prefix SENTINEL_ALPHA_TEST suffix")
    hits_beta = detector.scan_buffer(b"prefix SENTINEL_BETA_TEST suffix")
    assert [h.identifier for h in hits_alpha] == ["good_alpha"]
    assert [h.identifier for h in hits_beta] == ["good_beta"]
