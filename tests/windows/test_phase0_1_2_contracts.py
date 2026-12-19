"""Adversarial & contract tests for Phase 0 (8-column matrix + VM harness), Phase 1 (sequence/loss/mapping), and Phase 2 (registry operation contracts + metadata)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from sentinel.cli.main import main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.capability_registry import CapabilityRegistry
from sentinel.engine.integrations.event_normalizer import (
    EventNormalizer,
    NormalizedEventType,
    SequenceTracker,
)
from sentinel.engine.integrations.registry_policy import (
    REGISTRY_OPERATION_CONTRACTS,
    RegistryOperation,
    RegistryPolicyEngine,
    get_registry_operation_contracts,
)
from sentinel.engine.integrations.windows_events import WindowsEventCorrelator
from sentinel.engine.integrations.windows_service import (
    DriverMessage,
    EventFlag,
    FileIdentity,
    MessageType,
    PolicyMode,
    PolicySnapshot,
    StatusCode,
    WindowsServiceBridge,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.service.server import SentinelLocalService

ROOT = Path(__file__).resolve().parents[2]


def test_phase0_evidence_matrix_and_vm_harness(tmp_path: Path) -> None:
    harness = ROOT / "scripts" / "windows_vm_harness.ps1"
    assert harness.is_file()
    ps1_text = harness.read_text(encoding="utf-8")
    assert "testsigning" in ps1_text
    assert "Minidump" in ps1_text
    assert "0x000009BB" in ps1_text
    assert "collected_evidence_only_requires_manual_review" in ps1_text

    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    try:
        report = CapabilityRegistry.collect(engine=engine, repo_root=ROOT)
        payload = report.to_dict()
        matrix = payload["evidence_matrix"]
        assert isinstance(matrix, list) and len(matrix) == len(report.capabilities)

        expected_cols = {
            "code_exists",
            "unit_tested",
            "native_build",
            "runtime_registered",
            "events_delivered",
            "policy_evaluated",
            "block_demonstrated",
            "recovery_tested",
        }
        by_id = {row["capability_id"]: row for row in matrix}
        for row in matrix:
            assert expected_cols.issubset(set(row.keys()))

        # Native kernel/WFP capabilities must never claim runtime validation or blocking
        for native_id in ("minifilter_driver", "elam_ppl_boot", "wfp_network_bridge"):
            assert by_id[native_id]["block_demonstrated"] is False
            assert by_id[native_id]["lifecycle_state"] != "vm_validated"
        assert by_id["wsc_mvi_registration"]["lifecycle_state"] == "unavailable"
    finally:
        engine.shutdown()


def test_phase1_sequence_tracker_gaps_replays_reconcile_and_file_ops(tmp_path: Path) -> None:
    tracker = SequenceTracker()
    assert tracker.record(None) == "unsequenced"
    assert tracker.record(1) == "ok"
    assert tracker.record(2) == "ok"
    assert tracker.record(2) == "replay"
    assert tracker.record(1) == "replay"
    assert tracker.record(5) == "gap"  # skipped 3, 4
    tracker.record_drop(3)
    rec = tracker.reconcile(expected_next_sequence=8)  # skipped 6, 7
    assert rec["gaps"] == 2
    assert rec["missing_events_estimated"] == 4
    assert rec["replays"] == 2
    assert rec["dropped"] == 3
    assert rec["reconciliations"] == 1

    # Verify FILE_CREATE and FILE_CLEANUP normalized event mappings
    dummy = tmp_path / "a.txt"
    dummy.write_text("ok", encoding="utf-8")
    st = dummy.stat()
    fid = FileIdentity(
        path=str(dummy),
        volume_serial=int(st.st_dev),
        file_id=f"{st.st_ino:016x}",
        size_bytes=int(st.st_size),
        mtime_ns=int(st.st_mtime_ns),
    )
    for op, expected in (("create", NormalizedEventType.FILE_CREATE), ("cleanup", NormalizedEventType.FILE_CLEANUP)):
        ev = EventNormalizer.from_driver_message(
            DriverMessage(
                protocol_version=2,
                message_type=MessageType.FILE_EVENT,
                payload_length=0,
                request_id=f"req-{op}",
                correlation_id="corr-op",
                timestamp_utc_ns=1_000,
                flags=0,
                status_code=StatusCode.OK,
                file_identity=fid,
                payload={"operation": op, "sequence": 1},
            )
        )
        assert ev.event_type == expected

    # Verify correlator tracks gaps/replays across mixed event streams
    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    bridge = WindowsServiceBridge()
    bridge.apply_policy(PolicySnapshot(policy_version=2, mode=PolicyMode.AUDIT_ONLY).signed())
    correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=0.0)
    try:
        for req_id, seq in (("s1", 10), ("s2", 10), ("s3", 14)):
            correlator.process_message(
                DriverMessage(
                    protocol_version=2,
                    message_type=MessageType.PROCESS_EVENT,
                    payload_length=0,
                    request_id=req_id,
                    correlation_id="corr-seq",
                    timestamp_utc_ns=2_000 + seq,
                    flags=int(EventFlag.PROCESS_PROTECT),
                    status_code=StatusCode.OK,
                    payload={
                        "sequence": seq,
                        "process_event": {
                            "process_event": "create",
                            "process_id": 8000 + seq,
                            "create_time_100ns": 133700000000000000 + seq,
                            "image_path": r"C:\Temp\sample.exe",
                            "timestamp_utc_ns": 2_000 + seq,
                        },
                    },
                )
            )
        correlator.reconcile_event_stream(expected_next_sequence=17)
        metrics = correlator.get_metrics()
        assert metrics.replay_rejections >= 1
        assert metrics.sequence_gaps >= 2
        assert metrics.reconciliations_triggered >= 1
    finally:
        correlator.close()
        engine.shutdown()


def test_phase2_registry_contracts_metadata_and_idempotent_rollback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contracts = get_registry_operation_contracts()
    assert len(contracts) == len(REGISTRY_OPERATION_CONTRACTS) == 8
    ops = {row["operation"] for row in contracts}
    assert ops == {op.value for op in RegistryOperation}
    assert all(row["default_mode"] == "audit_only" for row in contracts)
    assert all(row["callback_validation_status"] == "implemented_not_validated" for row in contracts)

    # Evaluate rename_key, set_security, and restore_key preserving extended metadata
    pol = RegistryPolicyEngine(enforce_mode=False)
    for op, extra in (
        ("rename_key", {"new_key_path": r"HKLM\System\CurrentControlSet\Services\SentinelSvcRenamed"}),
        ("set_security", {"security_descriptor": "D:(A;;GA;;;WD)"}),
        ("restore_key", {"value_type": "REG_BINARY"}),
    ):
        dec = pol.evaluate(
            key_path=r"HKLM\System\CurrentControlSet\Services\SentinelService",
            operation=op,
            process_name=r"C:\Temp\tamper.exe",
            prior_value_data="orig",
            value_data="new",
            **extra,
        )
        assert dec.matched is True
        assert dec.snapshot_id.startswith("regsnap-")

    snaps = {s.operation: s for s in pol.list_rollback_snapshots()}
    assert snaps["rename_key"].new_key_path.endswith("SentinelSvcRenamed")
    assert snaps["set_security"].security_descriptor == "D:(A;;GA;;;WD)"
    assert snaps["restore_key"].value_type == "REG_BINARY"

    # Idempotent rollback preserves first restored_at_utc
    first = pol.mark_snapshot_restored(snaps["rename_key"].snapshot_id)
    assert first is not None and first.restored is True and first.restored_at_utc
    second = pol.mark_snapshot_restored(snaps["rename_key"].snapshot_id)
    assert second is not None and second.restored_at_utc == first.restored_at_utc

    # Correlator forwards value_type / security_descriptor / new_key_path / prior_value_data end-to-end
    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    bridge = WindowsServiceBridge()
    bridge.apply_policy(PolicySnapshot(policy_version=2, mode=PolicyMode.AUDIT_ONLY).signed())
    correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=0.0)
    try:
        correlator.process_message(
            DriverMessage(
                protocol_version=2,
                message_type=MessageType.FILE_EVENT,
                payload_length=0,
                request_id="req-reg-meta",
                correlation_id="corr-reg-meta",
                timestamp_utc_ns=5_000,
                flags=int(EventFlag.PROCESS_PROTECT),
                status_code=StatusCode.OK,
                payload={
                    "sequence": 1,
                    "process_context": {
                        "process_id": 9100,
                        "create_time_100ns": 133700000000009100,
                        "image_path": r"C:\Temp\evil.exe",
                    },
                    "registry_event": {
                        "hive": "HKLM",
                        "key_path": r"HKLM\System\CurrentControlSet\Services\SentinelService",
                        "operation": "set_security",
                        "security_descriptor": "D:(D;;WD;;;BA)",
                        "prior_value_data": "D:(A;;GA;;;SY)",
                        "value_type": "REG_SD",
                    },
                },
            )
        )
        eng_snaps = engine.get_registry_rollback_snapshots()
        assert len(eng_snaps) == 1
        assert eng_snaps[0]["security_descriptor"] == "D:(D;;WD;;;BA)"
        assert eng_snaps[0]["prior_value_data"] == "D:(A;;GA;;;SY)"
        assert eng_snaps[0]["value_type"] == "REG_SD"
    finally:
        correlator.close()
        engine.shutdown()

    # REST GET /api/v1/registry/contracts & CLI registry-contracts
    engine2 = SentinelEngine(definition_store=store)
    svc = SentinelLocalService(engine=engine2, vault_dir=tmp_path / "vault", host="127.0.0.1", port=0)
    svc.start()
    try:
        base_url = f"http://127.0.0.1:{svc.port}"
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{base_url}/api/v1/registry/contracts", timeout=5)  # nosec B310
        assert exc.value.code == 401

        req = urllib.request.Request(
            f"{base_url}/api/v1/registry/contracts",
            headers={"Authorization": f"Bearer {svc.auth_token}"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
        assert body["count"] == 8
    finally:
        svc.stop()
        engine2.shutdown()

    assert cli_main(["protection", "registry-contracts", "--json"]) == 0
    cli_body = json.loads(capsys.readouterr().out)
    assert cli_body["count"] == 8
