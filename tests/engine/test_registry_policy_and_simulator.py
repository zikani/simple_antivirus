"""Tests for audit-first RegistryPolicyEngine, RegistryEventSimulator, PersistenceMonitor, and RegistryBackupRemediation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel.engine.behavioral.models import RegistryModificationEvent
from sentinel.engine.behavioral.persistence_monitor import PersistenceMonitor
from sentinel.engine.integrations.registry_policy import (
    REGISTRY_POLICY_VERSION,
    RegistryEventSimulator,
    RegistryOperation,
    RegistryPolicyEngine,
    RegistryRule,
    RegistryRuleAction,
)
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import RecoverableQuarantineService
from sentinel.engine.response.remediation import (
    RemediationActionType,
    RemediationCoordinator,
)


def test_registry_policy_audit_first_expiry_and_conflict_explanation() -> None:
    engine = RegistryPolicyEngine(enforce_mode=False)
    assert engine.enforce_mode is False
    assert engine.policy_version == REGISTRY_POLICY_VERSION

    # 1) Critical self-defense key reports would-block in audit mode, NOT enforced block
    decision = engine.evaluate(
        key_path=r"HKLM\System\CurrentControlSet\Services\SentinelService",
        operation="set_value",
        value_name="Start",
        value_data="4",
        process_name=r"C:\Temp\attacker.exe",
    )
    assert decision.matched is True
    assert decision.rule_id == "REG_SELF_DEFENSE_SERVICE"
    assert decision.enforce_mode is False
    assert decision.effective_action == RegistryRuleAction.AUDIT
    assert decision.audit_would_block is True
    assert len(engine.list_rollback_snapshots()) == 1

    # 2) Expired rule must not fire and counts toward expired_rules_skipped
    past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    engine.add_rule(
        RegistryRule(
            rule_id="REG_EXPIRED_CUSTOM",
            title="Expired temporary rule",
            key_pattern=r"\\software\\testexpired$",
            operations=(RegistryOperation.SET_VALUE,),
            recommended_action=RegistryRuleAction.ALERT,
            expires_at=past,
            priority=5,
        )
    )
    exp_dec = engine.evaluate(
        key_path=r"HKCU\Software\TestExpired",
        operation="set_value",
        value_name="X",
        value_data="1",
        process_name="powershell.exe",
    )
    assert exp_dec.matched is False
    assert engine.stats()["expired_rules_skipped"] >= 1

    # 3) Precedence / conflict explanation when multiple rules match Run key with powershell
    multi = engine.evaluate(
        key_path=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        operation="set_value",
        value_name="Updater",
        value_data="powershell -enc AAAA",
        process_name="unknown_script.exe",
    )
    assert multi.matched is True
    assert multi.rule_id == "REG_AUTORUN_HIGH_RISK_PAYLOAD"
    assert "REG_AUTORUN_PERSISTENCE" in multi.matched_rule_ids
    assert "Selected" in multi.conflict_explanation or "selected" in multi.conflict_explanation

    # 4) Explicit ALLOW overrides higher-number alerts cleanly
    engine.add_rule(
        RegistryRule(
            rule_id="REG_ALLOW_SIGNED_UPDATER",
            title="Allow verified updater Run value",
            key_pattern=r"\\software\\microsoft\\windows\\currentversion\\run$",
            operations=(RegistryOperation.SET_VALUE,),
            value_name_pattern=r"^SignedUpdater$",
            recommended_action=RegistryRuleAction.ALLOW,
            priority=1,
        )
    )
    allow_dec = engine.evaluate(
        key_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        operation="set_value",
        value_name="SignedUpdater",
        value_data="powershell -File C:\\Program Files\\Vendor\\update.ps1",
        process_name="vendor_updater.exe",
    )
    assert allow_dec.matched is True
    assert allow_dec.effective_action == RegistryRuleAction.ALLOW


def test_registry_event_simulator_and_persistence_monitor_compatibility() -> None:
    sim = RegistryEventSimulator()
    batch = sim.simulate_batch()
    assert batch["enforce_mode"] is False
    assert batch["total_cases"] >= 6
    assert batch["mismatches"] == 0

    monitor = PersistenceMonitor()
    alerts = monitor.inspect_registry_event(
        RegistryModificationEvent(
            key_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            value_name="BadRun",
            value_data=r"powershell -nop -w hidden -c calc.exe",
            process_name="cmd.exe",
            pid=2222,
        )
    )
    assert len(alerts) == 1
    assert alerts[0].rule_id == "REG_AUTORUN_PERSISTENCE"
    assert alerts[0].severity.value == "high"
    assert alerts[0].mitre_technique == "T1547.001"


def test_registry_backup_remediation_plan_execute_and_rollback(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    audit = ResponseAuditLog(tmp_path / "audit.db")
    q_svc = RecoverableQuarantineService(vault)
    reg_policy = RegistryPolicyEngine(enforce_mode=False)
    coord = RemediationCoordinator(q_svc, audit_log=audit, registry_policy_engine=reg_policy)

    plan = coord.plan(
        RemediationActionType.REGISTRY_BACKUP,
        Path(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
        authorized=True,
        reason="Preserve pre-remediation registry value",
        value_name="EvilUpdater",
        prior_value_data=r"C:\Program Files\App\legit.exe",
        new_value_data=r"powershell -enc bad",
    )
    assert plan.supported is True
    assert plan.reversible is True

    outcome = coord.execute(plan)
    assert outcome.success is True
    assert outcome.executed is True
    assert outcome.entry_id is not None

    snaps = reg_policy.list_rollback_snapshots()
    assert len(snaps) == 1
    assert snaps[0].snapshot_id == outcome.entry_id
    assert snaps[0].value_name == "EvilUpdater"
    assert snaps[0].prior_value_data == r"C:\Program Files\App\legit.exe"

    rb = coord.rollback(outcome)
    assert rb.success is True
    assert rb.rolled_back is True


def test_registry_identity_hardening_rejects_masquerading_processes() -> None:
    engine = RegistryPolicyEngine(enforce_mode=False)

    # Spoofed svchost.exe in Temp without verified signature must NOT bypass rules
    spoof_temp = engine.evaluate(
        key_path=r"HKLM\System\CurrentControlSet\Services\EvilSvc",
        operation="set_value",
        value_name="ImagePath",
        value_data=r"C:\Temp\evil.exe",
        process_name=r"C:\Temp\svchost.exe",
        signer_status="unsigned",
    )
    assert spoof_temp.matched is True
    assert spoof_temp.process_identity_trusted is False

    # Even in a trusted system directory, unsigned TrustedInstaller must NOT bypass self-defense
    unsigned_ti = engine.evaluate(
        key_path=r"HKLM\System\CurrentControlSet\Services\SentinelService",
        operation="set_value",
        value_name="Start",
        value_data="4",
        process_name=r"C:\Windows\servicing\TrustedInstaller.exe",
        signer_status="unsigned",
    )
    assert unsigned_ti.matched is True
    assert unsigned_ti.rule_id == "REG_SELF_DEFENSE_SERVICE"
    assert unsigned_ti.process_identity_trusted is False

    # Verified signed TrustedInstaller in servicing dir bypasses standard service maintenance
    verified_ti = engine.evaluate(
        key_path=r"HKLM\System\CurrentControlSet\Services\wuauserv",
        operation="set_value",
        value_name="ImagePath",
        value_data=r"C:\Windows\System32\svchost.exe -k netsvcs",
        process_name=r"C:\Windows\servicing\TrustedInstaller.exe",
        signer_status="signed_verified",
        signer_name="Microsoft Windows",
    )
    assert verified_ti.matched is False
    assert verified_ti.process_identity_trusted is True

    # Unknown signer status without verification must fail closed (trigger rule)
    unknown_svc = engine.evaluate(
        key_path=r"HKLM\System\CurrentControlSet\Services\SentinelService",
        operation="set_value",
        value_name="Start",
        value_data="4",
        process_name=r"C:\Windows\System32\msiexec.exe",
        signer_status="unknown",
    )
    assert unknown_svc.matched is True
    assert unknown_svc.process_identity_trusted is False

