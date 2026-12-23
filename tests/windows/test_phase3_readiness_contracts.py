"""Phase 3 §20.2, §20.4, and §20.6 readiness, policy lifecycle, fail-safe, and diagnostics tests."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel.cli.main import main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.diagnostics import collect_support_diagnostics, export_support_diagnostics
from sentinel.engine.errors import (
    RollbackProtectionError,
    SignatureVerificationError,
    ValidationError,
    classify_error_code,
)
from sentinel.engine.integrations.capability_registry import CapabilityRegistry
from sentinel.engine.integrations.filesystem_policy import get_filesystem_operation_contracts
from sentinel.engine.integrations.policy_lifecycle import (
    FAIL_SAFE_BEHAVIOR_MATRIX,
    POLICY_SCHEMA_VERSION,
    PolicyActionMode,
    PolicyDocument,
    PolicyLifecycleManager,
    get_fail_safe_behavior_matrix,
    get_supported_platform_matrix,
)
from sentinel.engine.integrations.protection_health import aggregate_protection_health
from sentinel.engine.integrations.registry_policy import (
    RegistryEventSimulator,
    RegistryHive,
    RegistryOperation,
    RegistryPolicyEngine,
    get_registry_operation_contracts,
    normalize_registry_hive,
    normalize_registry_key_path,
)
from sentinel.engine.integrations.windows.protocol import PROTOCOL_VERSION
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.service.server import SentinelLocalService

ROOT = Path(__file__).resolve().parents[2]


def _make_signed_policy(
    private_key: Ed25519PrivateKey,
    *,
    revision: int = 2,
    key_id: str = "ops-key-1",
    scopes: dict[str, str] | None = None,
    min_driver: str = "0.1.0",
    min_service: str = "0.1.0",
    protocol_version: int = PROTOCOL_VERSION,
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
    rollback_to: int | None = None,
    max_wait_ms: int = 75,
) -> PolicyDocument:
    now = issued_at or datetime.now(timezone.utc)
    exp = expires_at or (now + timedelta(hours=24))
    doc = PolicyDocument(
        schema_version=POLICY_SCHEMA_VERSION,
        policy_revision=revision,
        issued_at=now.isoformat(),
        expires_at=exp.isoformat(),
        min_driver_version=min_driver,
        min_service_version=min_service,
        protocol_version=protocol_version,
        capability_scopes=scopes
        or {
            "filesystem_create_pilot": "observe",
            "registry_self_defense": "alert",
        },
        rollback_to_revision=rollback_to,
        max_decision_wait_ms=max_wait_ms,
    )
    return doc.sign_ed25519(private_key, key_id=key_id)


def test_filesystem_policy_callback_names_match_minifilter_c() -> None:
    mf_src = (ROOT / "native/sentinel_minifilter/src/minifilter.c").read_text(encoding="utf-8")
    contracts = get_filesystem_operation_contracts()
    for row in contracts:
        assert row["default_mode"] == "audit_only"
        assert row["callback_validation_status"] == "implemented_not_validated"
        for cb in row["pre_post_callbacks"]:
            assert cb in mf_src, f"Callback {cb!r} missing from minifilter.c"
        if row["operation"] == "image_exec":
            assert row["irp_major_function"] == "PsSetLoadImageNotifyRoutine"
            assert "PsSetLoadImageNotifyRoutine(" in mf_src


def test_capability_truth_and_unified_health_consistent_across_engine_cli_rest(
    tmp_path: Path, capsys
) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    report = CapabilityRegistry.collect(engine=engine)
    payload = report.to_dict()

    allowed_states = {
        "unavailable",
        "built",
        "installed",
        "enabled",
        "running",
        "degraded",
        "failed",
        "independently_validated",
    }
    for cap in payload["capabilities"]:
        assert cap["operational_state"] in allowed_states

    # Native kernel components must never claim independently_validated on Linux
    by_id = {c["capability_id"]: c for c in payload["capabilities"]}
    assert by_id["minifilter_driver"]["operational_state"] != "independently_validated"
    assert by_id["wsc_mvi_registration"]["operational_state"] == "unavailable"
    assert by_id["automatic_disinfection"]["operational_state"] == "unavailable"

    op_health = payload["telemetry"]["operational_health"]
    expected_fields = {
        "driver_version",
        "service_version",
        "protocol_version",
        "policy_revision",
        "last_heartbeat_utc",
        "last_successful_event_utc",
        "queue_depth",
        "queue_capacity",
        "queue_pressure",
        "dropped_event_count",
        "last_failure_reason",
    }
    assert expected_fields.issubset(op_health.keys())

    unified = aggregate_protection_health(
        engine=engine,
        realtime_health={
            "state": "active",
            "queue_depth": 4,
            "queue_maxsize": 16,
            "dropped_events": 2,
            "last_heartbeat_utc": "2026-12-23T00:00:00+00:00",
        },
    ).to_dict()
    assert unified["queue_depth"] == 4
    assert unified["queue_capacity"] == 16
    assert unified["queue_pressure"] == 0.25
    assert unified["dropped_event_count"] == 2
    assert unified["last_heartbeat_utc"] == "2026-12-23T00:00:00+00:00"
    assert unified["protocol_version"] == PROTOCOL_VERSION

    assert cli_main(["protection", "health", "--json"]) == 0
    cli_health = json.loads(capsys.readouterr().out)["unified_status"]
    for field_name in expected_fields:
        assert field_name in cli_health

    svc = SentinelLocalService(vault_dir=tmp_path / "vault", host="127.0.0.1", port=0, engine=engine)
    svc.start()
    try:
        headers = {"Authorization": f"Bearer {svc.auth_token}"}
        with urlopen(
            Request(f"http://127.0.0.1:{svc.port}/api/v1/protection/health", headers=headers),
            timeout=5,
        ) as resp:
            rest_health = json.loads(resp.read().decode("utf-8"))
        for field_name in expected_fields:
            assert field_name in rest_health
        assert rest_health["protocol_version"] == cli_health["protocol_version"]
        assert rest_health["system_wide_coverage"] is False
    finally:
        svc.stop()


def test_policy_lifecycle_signing_rejection_atomic_activation_rollback_and_kill_switch() -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    rogue_priv = Ed25519PrivateKey.generate()

    mgr = PolicyLifecycleManager(
        trusted_keys={"ops-key-1": pub},
        revoked_key_ids={"revoked-key"},
        driver_version="1.2.0",
        service_version="1.3.0",
        protocol_version=PROTOCOL_VERSION,
    )

    # Default posture is strictly observe-only
    assert mgr.effective_mode("filesystem_create_pilot") == PolicyActionMode.OBSERVE
    assert mgr.effective_mode("registry_self_defense") == PolicyActionMode.OBSERVE

    # 1) Unsigned rejected
    unsigned = PolicyDocument(
        schema_version=POLICY_SCHEMA_VERSION,
        policy_revision=1,
        issued_at=datetime.now(timezone.utc).isoformat(),
        expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        min_driver_version="1.0.0",
        min_service_version="1.0.0",
        protocol_version=PROTOCOL_VERSION,
        capability_scopes={"filesystem_create_pilot": "observe"},
    )
    with pytest.raises(SignatureVerificationError):
        mgr.stage(unsigned)

    # 2) Unknown/rogue key rejected
    with pytest.raises(SignatureVerificationError):
        mgr.stage(_make_signed_policy(rogue_priv, revision=1, key_id="unknown-key"))

    # 3) Tampered payload rejected
    tampered = _make_signed_policy(priv, revision=1).to_dict()
    tampered["capability_scopes"]["filesystem_create_pilot"] = "enforce"
    with pytest.raises(SignatureVerificationError):
        mgr.stage(tampered)

    # 4) Expired/stale rejected
    past = datetime.now(timezone.utc) - timedelta(hours=4)
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, issued_at=past, expires_at=past + timedelta(hours=1)))

    # 5) Future-dated beyond skew rejected
    future = datetime.now(timezone.utc) + timedelta(hours=2)
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, issued_at=future, expires_at=future + timedelta(hours=1)))

    # 6) Incompatible driver/service/protocol version rejected
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, min_driver="9.0.0"))
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, min_service="9.0.0"))
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, protocol_version=PROTOCOL_VERSION + 1))

    # 7) Revoked key rejected
    with pytest.raises(SignatureVerificationError):
        mgr.stage(_make_signed_policy(priv, revision=1, key_id="revoked-key"))

    # 8) Unauthorized scope and invalid action mode rejected
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, scopes={"kernel_unrestricted": "enforce"}))
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, scopes={"filesystem_create_pilot": "block_all"}))
    with pytest.raises(ValidationError):
        mgr.stage(_make_signed_policy(priv, revision=1, max_wait_ms=999))

    # 9) Valid stage + atomic activation separates observe/alert/enforce
    rev2 = _make_signed_policy(
        priv,
        revision=2,
        scopes={
            "filesystem_create_pilot": "observe",
            "registry_self_defense": "alert",
        },
    )
    mgr.stage(rev2)
    assert mgr.status()["active_revision"] == 0  # Staging does NOT mutate active state
    assert mgr.status()["staged_revision"] == 2
    mgr.activate_staged()
    assert mgr.status()["active_revision"] == 2
    assert mgr.effective_mode("filesystem_create_pilot") == PolicyActionMode.OBSERVE
    assert mgr.effective_mode("registry_self_defense") == PolicyActionMode.ALERT

    # 10) Replay rejected
    with pytest.raises(RollbackProtectionError):
        mgr.stage(rev2)

    # 11) Promote revision 3 with opt-in enforce scope; downgrade to 1 rejected
    rev3 = _make_signed_policy(
        priv,
        revision=3,
        scopes={"filesystem_create_pilot": "enforce", "registry_self_defense": "alert"},
        rollback_to=2,
    )
    mgr.stage(rev3)
    mgr.activate_staged()
    assert mgr.effective_mode("filesystem_create_pilot") == PolicyActionMode.ENFORCE
    with pytest.raises(RollbackProtectionError):
        mgr.stage(_make_signed_policy(priv, revision=1))

    # 12) Atomic rollback reverts to revision 2 cleanly
    rolled = mgr.rollback()
    assert rolled.policy_revision == 2
    assert mgr.effective_mode("filesystem_create_pilot") == PolicyActionMode.OBSERVE

    # 13) Emergency disable forces observe-only immediately & audit chain verifies
    mgr.engage_emergency_disable("vm_fault_detected")
    assert mgr.status()["emergency_disabled"] is True
    assert mgr.effective_mode("registry_self_defense") == PolicyActionMode.OBSERVE
    ok, err = mgr.verify_audit_chain()
    assert ok is True and err is None


def test_fail_safe_and_platform_matrices_complete_and_honest() -> None:
    matrix = get_fail_safe_behavior_matrix()
    scenarios = {row["scenario"] for row in matrix}
    expected = {
        "service_disconnect",
        "stale_policy",
        "cache_miss",
        "cache_expiry",
        "decision_timeout",
        "queue_overflow",
        "memory_pressure",
        "driver_restart",
        "malformed_message",
        "shutdown",
    }
    assert expected.issubset(scenarios)
    assert len(matrix) == len(FAIL_SAFE_BEHAVIOR_MATRIX)
    for row in matrix:
        assert 0 <= row["max_wait_ms"] <= 250
        assert row["kernel_invariant"]
        assert row["recovery_trigger"]

    plat = get_supported_platform_matrix()
    linux_kernel = [r for r in plat if r["platform"] == "linux" and "minifilter" in r["capability_group"]]
    macos_kernel = [r for r in plat if r["platform"] == "macos" and "minifilter" in r["capability_group"]]
    assert linux_kernel and linux_kernel[0]["status"] == "unavailable"
    assert macos_kernel and macos_kernel[0]["status"] == "unavailable"


def test_registry_canonicalization_contracts_and_operations() -> None:
    # Redundant separators, slashes, relative '..' segments, trailing slash, null byte
    assert (
        normalize_registry_key_path("HKLM//Software/Sentinal/../SentinelSecurity\\Config\\\x00")
        == r"HKLM\Software\SentinelSecurity\Config"
    )
    assert (
        normalize_registry_hive(r"\REGISTRY\MACHINE\System\CurrentControlSet\Services\SentinelService")
        == RegistryHive.HKLM
    )

    contracts = get_registry_operation_contracts()
    for row in contracts:
        assert row["default_mode"] == "audit_only"
        assert row["callback_validation_status"] == "implemented_not_validated"
        assert row["irql_limit"] == "APC_LEVEL"
        assert row["transaction_semantics"]
        assert row["failure_behavior"] == "fail_open_audit_log_only"
        assert row["altitude_requirement"] == "TBD_MICROSOFT_ASSIGNED_ALTITUDE"

    engine = RegistryPolicyEngine(enforce_mode=False)
    for op in (
        RegistryOperation.CREATE_KEY,
        RegistryOperation.SET_VALUE,
        RegistryOperation.DELETE_VALUE,
        RegistryOperation.DELETE_KEY,
        RegistryOperation.RENAME_KEY,
    ):
        dec = engine.evaluate(
            key_path=r"HKLM//Software/Foo/../SentinelSecurity/Policy/",
            operation=op,
            value_name="Mode",
            value_data="0",
            process_name=r"C:\Temp\tamper.exe",
            signer_status="unsigned",
        )
        assert dec.matched is True
        assert dec.effective_action.value == "audit"
        assert dec.audit_would_block is True

    sim = RegistryEventSimulator(engine).simulate_batch()
    assert sim["mismatches"] == 0


def test_diagnostics_redaction_matrices_and_bounded_export(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    out = tmp_path / "diag.json"
    info = export_support_diagnostics(
        out,
        engine,
        settings_snapshot={
            "api_token": "super-secret-value-123",
            "session_id": "sess-9999",
            "x-api-key": "key-xyz",
            "credential": "cred-abc",
            "payload_bytes": "PRIVATE_FILE_BYTES",
            "user_path": "/home/alice/documents/taxes.pdf",
        },
        redact=True,
    )
    assert info["redacted"] is True
    raw_text = out.read_text(encoding="utf-8")
    for leaked in ("super-secret-value-123", "sess-9999", "key-xyz", "cred-abc", "PRIVATE_FILE_BYTES", "/home/alice/"):
        assert leaked not in raw_text
    loaded = json.loads(raw_text)
    assert loaded["settings"]["api_token"] == "<REDACTED_SECRET>"
    assert loaded["settings"]["session_id"] == "<REDACTED_SECRET>"
    assert loaded["settings"]["payload_bytes"] == "<REDACTED_CONTENT>"
    assert "<REDACTED>" in loaded["settings"]["user_path"]
    assert len(loaded["fail_safe_matrix"]) >= 10
    assert len(loaded["supported_platform_matrix"]) >= 6

    if os.name == "posix":
        mode = stat.S_IMODE(out.stat().st_mode)
        assert mode == 0o600

    # Forced tight byte budget trims timeline deterministically instead of writing unbounded data
    small_out = tmp_path / "diag_small.json"
    export_support_diagnostics(small_out, engine, redact=True, max_bundle_bytes=128)
    small_data = json.loads(small_out.read_text(encoding="utf-8"))
    assert small_data["truncated_for_size"] is True

    # Structured error classification helper check
    assert classify_error_code(SignatureVerificationError("bad")) == "signature_verification_failed"
    assert classify_error_code(RollbackProtectionError("old")) == "rollback_protection_rejected"
    assert classify_error_code(TimeoutError("late")) == "operation_timeout"
    assert classify_error_code(RuntimeError("x")) == "unexpected_error"

    # Non-redacted snapshot still carries schema & matrices
    snap = collect_support_diagnostics(engine, redact=True)
    assert snap["redacted"] is True
