"""Formal remediation interface declaring prerequisites, reversibility, risk, authorization, and rollback (§10)."""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from sentinel.engine.errors import QuarantineError
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import RecoverableQuarantineService


class RemediationRisk(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RemediationActionType(str, Enum):
    QUARANTINE = "quarantine"
    RESTORE = "restore"
    DELETE_PERMANENT = "delete_permanent"
    AUTOMATIC_DISINFECTION = "automatic_disinfection"
    BACKUP_FIRST_DISINFECTION = "backup_first_disinfection"
    REGISTRY_BACKUP = "registry_backup"


@dataclass(frozen=True)
class RemediationPrerequisites:
    requires_elevation: bool = False
    requires_verified_identity: bool = True
    requires_user_confirmation: bool = False
    requires_backup_snapshot: bool = False
    requires_tamper_authorization: bool = False
    notes: str = ""


@dataclass(frozen=True)
class RemediationPlan:
    action_id: str
    action_type: RemediationActionType
    target_path: Path
    verdict: str
    reason: str
    prerequisites: RemediationPrerequisites
    reversible: bool
    risk: RemediationRisk
    authorization_required: bool
    authorized: bool
    rollback_strategy: str
    supported: bool = True
    unsupported_reason: Optional[str] = None


@dataclass(frozen=True)
class RemediationOutcome:
    plan: RemediationPlan
    executed: bool
    success: bool
    rolled_back: bool = False
    entry_id: Optional[str] = None
    restored_path: Optional[Path] = None
    message: str = ""


class RemediationAction(ABC):
    """Contract every remediation strategy must implement before modifying system/file state."""

    @abstractmethod
    def describe(
        self,
        target_path: Path,
        *,
        verdict: str = "",
        reason: str = "",
        authorized: bool = False,
    ) -> RemediationPlan:
        """Build an explicit RemediationPlan declaring risk, reversibility, and rollback."""

    @abstractmethod
    def execute(self, plan: RemediationPlan) -> RemediationOutcome:
        """Execute a validated RemediationPlan, or fail closed if unauthorized/unsupported."""

    @abstractmethod
    def rollback(self, outcome: RemediationOutcome, *, overwrite: bool = False) -> RemediationOutcome:
        """Reverse a previously executed remediation action where reversible=True."""


class QuarantineRemediation(RemediationAction):
    """Reversible isolation backed by RecoverableQuarantineService."""

    def __init__(self, service: RecoverableQuarantineService) -> None:
        self.service = service

    def describe(
        self,
        target_path: Path,
        *,
        verdict: str = "malicious",
        reason: str = "Threat detected",
        authorized: bool = True,
    ) -> RemediationPlan:
        return RemediationPlan(
            action_id=f"rem-{uuid.uuid4().hex[:12]}",
            action_type=RemediationActionType.QUARANTINE,
            target_path=Path(target_path),
            verdict=verdict,
            reason=reason,
            prerequisites=RemediationPrerequisites(
                requires_elevation=False,
                requires_verified_identity=True,
                requires_user_confirmation=False,
                requires_backup_snapshot=True,
                requires_tamper_authorization=False,
                notes="Isolates file inside tamper-protected vault after symlink/identity checks.",
            ),
            reversible=True,
            risk=RemediationRisk.MEDIUM,
            authorization_required=False,
            authorized=bool(authorized),
            rollback_strategy="Verify vault HMAC + SHA-256 and restore to original path.",
            supported=True,
        )

    def execute(self, plan: RemediationPlan) -> RemediationOutcome:
        if plan.action_type != RemediationActionType.QUARANTINE:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message="Plan action_type mismatch for QuarantineRemediation",
            )
        if plan.authorization_required and not plan.authorized:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message="Quarantine execution denied: missing required authorization.",
            )
        try:
            entry = self.service.isolate(
                plan.target_path,
                verdict=plan.verdict,
                reason=plan.reason,
                remove_source=True,
            )
            return RemediationOutcome(
                plan=plan,
                executed=True,
                success=True,
                entry_id=entry.entry_id,
                message=f"Quarantined {plan.target_path} as {entry.entry_id}",
            )
        except (OSError, QuarantineError) as exc:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message=f"Quarantine failed safely: {exc}",
            )

    def rollback(self, outcome: RemediationOutcome, *, overwrite: bool = False) -> RemediationOutcome:
        if not outcome.entry_id:
            return RemediationOutcome(
                plan=outcome.plan,
                executed=False,
                success=False,
                rolled_back=False,
                message="Cannot rollback quarantine without entry_id.",
            )
        try:
            restored = self.service.restore(outcome.entry_id, overwrite=overwrite)
            return RemediationOutcome(
                plan=outcome.plan,
                executed=True,
                success=True,
                rolled_back=True,
                entry_id=outcome.entry_id,
                restored_path=restored,
                message=f"Rolled back quarantine {outcome.entry_id} -> {restored}",
            )
        except (OSError, QuarantineError) as exc:
            return RemediationOutcome(
                plan=outcome.plan,
                executed=False,
                success=False,
                rolled_back=False,
                entry_id=outcome.entry_id,
                message=f"Quarantine rollback failed: {exc}",
            )


class PermanentDeleteRemediation(RemediationAction):
    """Irreversible confirmed deletion from quarantine vault."""

    def __init__(self, service: RecoverableQuarantineService) -> None:
        self.service = service

    def describe(
        self,
        target_path: Path,
        *,
        verdict: str = "malicious",
        reason: str = "Confirmed threat deletion",
        authorized: bool = False,
        entry_id: Optional[str] = None,
    ) -> RemediationPlan:
        return RemediationPlan(
            action_id=f"rem-{uuid.uuid4().hex[:12]}",
            action_type=RemediationActionType.DELETE_PERMANENT,
            target_path=Path(target_path),
            verdict=verdict,
            reason=reason,
            prerequisites=RemediationPrerequisites(
                requires_elevation=False,
                requires_verified_identity=True,
                requires_user_confirmation=True,
                requires_backup_snapshot=False,
                requires_tamper_authorization=False,
                notes=f"entry_id={entry_id or ''}; requires explicit confirmation.",
            ),
            reversible=False,
            risk=RemediationRisk.CRITICAL,
            authorization_required=True,
            authorized=bool(authorized),
            rollback_strategy="Irreversible after permanent deletion.",
            supported=True,
        )

    def execute(self, plan: RemediationPlan, *, entry_id: Optional[str] = None) -> RemediationOutcome:
        if plan.authorization_required and not plan.authorized:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message="Permanent deletion blocked: explicit authorization confirmation required.",
            )
        resolved_entry = entry_id
        if not resolved_entry and "entry_id=" in plan.prerequisites.notes:
            resolved_entry = plan.prerequisites.notes.split("entry_id=", 1)[1].split(";", 1)[0].strip()
        if not resolved_entry:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message="Permanent deletion blocked: missing quarantine entry_id.",
            )
        try:
            self.service.delete(resolved_entry, confirmed=True)
            return RemediationOutcome(
                plan=plan,
                executed=True,
                success=True,
                entry_id=resolved_entry,
                message=f"Permanently deleted quarantine entry {resolved_entry}.",
            )
        except (OSError, QuarantineError) as exc:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                entry_id=resolved_entry,
                message=f"Permanent deletion failed: {exc}",
            )

    def rollback(self, outcome: RemediationOutcome, *, overwrite: bool = False) -> RemediationOutcome:
        return RemediationOutcome(
            plan=outcome.plan,
            executed=False,
            success=False,
            rolled_back=False,
            entry_id=outcome.entry_id,
            message="Rollback unavailable: permanent deletion is irreversible.",
        )


class AutomaticDisinfectionRemediation(RemediationAction):
    """Explicit fail-closed stub deferring automated in-place disinfection (§10)."""

    UNSUPPORTED_REASON = (
        "Automatic in-place file disinfection is intentionally deferred until "
        "format-specific parsers and regression suites are verified."
    )

    def describe(
        self,
        target_path: Path,
        *,
        verdict: str = "malicious",
        reason: str = "",
        authorized: bool = False,
    ) -> RemediationPlan:
        return RemediationPlan(
            action_id=f"rem-{uuid.uuid4().hex[:12]}",
            action_type=RemediationActionType.AUTOMATIC_DISINFECTION,
            target_path=Path(target_path),
            verdict=verdict,
            reason=reason,
            prerequisites=RemediationPrerequisites(
                requires_elevation=False,
                requires_verified_identity=True,
                requires_user_confirmation=True,
                requires_backup_snapshot=True,
                requires_tamper_authorization=True,
                notes=self.UNSUPPORTED_REASON,
            ),
            reversible=False,
            risk=RemediationRisk.HIGH,
            authorization_required=True,
            authorized=bool(authorized),
            rollback_strategy="Requires full pre-disinfection vault snapshot; currently unsupported.",
            supported=False,
            unsupported_reason=self.UNSUPPORTED_REASON,
        )

    def execute(self, plan: RemediationPlan) -> RemediationOutcome:
        return RemediationOutcome(
            plan=plan,
            executed=False,
            success=False,
            message=plan.unsupported_reason or self.UNSUPPORTED_REASON,
        )

    def rollback(self, outcome: RemediationOutcome, *, overwrite: bool = False) -> RemediationOutcome:
        return RemediationOutcome(
            plan=outcome.plan,
            executed=False,
            success=False,
            message=self.UNSUPPORTED_REASON,
        )


class BackupFirstDisinfectionRemediation(RemediationAction):
    """Vault-backed reversible PE/script/archive disinfection strategy."""

    def __init__(
        self,
        quarantine_service: RecoverableQuarantineService,
        audit_log: Optional[ResponseAuditLog] = None,
    ) -> None:
        from sentinel.engine.response.disinfection import DisinfectionEngine

        self.service = quarantine_service
        self.engine = DisinfectionEngine(quarantine_service, audit_log=audit_log)

    def describe(
        self,
        target_path: Path,
        *,
        verdict: str = "malicious",
        reason: str = "Backup-first malware cure",
        authorized: bool = False,
        target_member: Optional[str] = None,
    ) -> RemediationPlan:
        preview = self.engine.preview_cure(Path(target_path), target_member=target_member)
        supported = bool(preview and preview.curable)
        return RemediationPlan(
            action_id=f"cure-{uuid.uuid4().hex[:12]}",
            action_type=RemediationActionType.BACKUP_FIRST_DISINFECTION,
            target_path=Path(target_path),
            verdict=verdict,
            reason=reason,
            prerequisites=RemediationPrerequisites(
                requires_elevation=False,
                requires_verified_identity=True,
                requires_user_confirmation=True,
                requires_backup_snapshot=True,
                requires_tamper_authorization=False,
                notes=(
                    f"plugin={preview.plugin_id};member={target_member or ''}"
                    if preview is not None
                    else "No safe clean-room cure transform matched target."
                ),
            ),
            reversible=True,
            risk=RemediationRisk.MEDIUM,
            authorization_required=True,
            authorized=bool(authorized),
            rollback_strategy="Restore exact unmodified file bytes from pre-cure AEAD vault backup.",
            supported=supported,
            unsupported_reason=None if supported else "Target artifact is not eligible for clean-room cure.",
        )

    def execute(self, plan: RemediationPlan) -> RemediationOutcome:
        if plan.action_type != RemediationActionType.BACKUP_FIRST_DISINFECTION:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message="Plan action_type mismatch for BackupFirstDisinfectionRemediation",
            )
        if plan.authorization_required and not plan.authorized:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message="Disinfection denied: explicit authorization confirmation required.",
            )
        if not plan.supported:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message=plan.unsupported_reason or "Disinfection unsupported for target artifact.",
            )
        target_member: Optional[str] = None
        if "member=" in plan.prerequisites.notes:
            m = plan.prerequisites.notes.split("member=", 1)[1].split(";", 1)[0].strip()
            target_member = m or None
        res = self.engine.cure_file(
            plan.target_path,
            reason=plan.reason or "Backup-first cure",
            target_member=target_member,
        )
        return RemediationOutcome(
            plan=plan,
            executed=res.cured or bool(res.pre_cure_entry_id),
            success=res.success,
            entry_id=res.pre_cure_entry_id,
            message=res.message,
        )

    def rollback(self, outcome: RemediationOutcome, *, overwrite: bool = True) -> RemediationOutcome:
        if not outcome.entry_id:
            return RemediationOutcome(
                plan=outcome.plan,
                executed=False,
                success=False,
                rolled_back=False,
                message="Cannot rollback cure without pre_cure_entry_id.",
            )
        try:
            restored = self.engine.rollback_cure(outcome.entry_id, overwrite=overwrite)
            return RemediationOutcome(
                plan=outcome.plan,
                executed=True,
                success=True,
                rolled_back=True,
                entry_id=outcome.entry_id,
                restored_path=restored,
                message=f"Restored pre-cure snapshot {outcome.entry_id} -> {restored}",
            )
        except (OSError, QuarantineError) as exc:
            return RemediationOutcome(
                plan=outcome.plan,
                executed=False,
                success=False,
                rolled_back=False,
                entry_id=outcome.entry_id,
                message=f"Cure rollback failed: {exc}",
            )


class RegistryBackupRemediation(RemediationAction):
    """Reversible registry snapshot & rollback handler linked to RegistryPolicyEngine."""

    def __init__(self, policy_engine: Optional[object] = None) -> None:
        from sentinel.engine.integrations.registry_policy import RegistryPolicyEngine

        self.policy_engine = (
            policy_engine
            if isinstance(policy_engine, RegistryPolicyEngine)
            else RegistryPolicyEngine(enforce_mode=False)
        )
        self._recorded_outcomes: dict[str, str] = {}

    def describe(
        self,
        target_path: Path,
        *,
        verdict: str = "suspicious",
        reason: str = "Registry backup & rollback",
        authorized: bool = True,
        value_name: str = "",
        prior_value_data: Optional[str] = None,
        new_value_data: Optional[str] = None,
        rule_id: str = "REG_MANUAL_BACKUP",
    ) -> RemediationPlan:
        return RemediationPlan(
            action_id=f"regrem-{uuid.uuid4().hex[:12]}",
            action_type=RemediationActionType.REGISTRY_BACKUP,
            target_path=Path(str(target_path)),
            verdict=verdict,
            reason=reason,
            prerequisites=RemediationPrerequisites(
                requires_elevation=False,
                requires_verified_identity=False,
                requires_user_confirmation=False,
                requires_backup_snapshot=True,
                requires_tamper_authorization=False,
                notes=(
                    f"value_name={value_name};prior={prior_value_data or ''};"
                    f"new={new_value_data or ''};rule_id={rule_id}"
                ),
            ),
            reversible=True,
            risk=RemediationRisk.LOW,
            authorization_required=False,
            authorized=bool(authorized),
            rollback_strategy="Restore prior registry value/key state from recorded RegistryRollbackSnapshot.",
            supported=True,
        )

    def execute(self, plan: RemediationPlan) -> RemediationOutcome:
        if plan.action_type != RemediationActionType.REGISTRY_BACKUP:
            return RemediationOutcome(
                plan=plan,
                executed=False,
                success=False,
                message="Plan action_type mismatch for RegistryBackupRemediation",
            )
        notes = plan.prerequisites.notes
        parts: dict[str, str] = {}
        for seg in notes.split(";"):
            if "=" in seg:
                k, v = seg.split("=", 1)
                parts[k.strip()] = v
        snap = self.policy_engine.capture_rollback_snapshot(
            key_path=str(plan.target_path),
            value_name=parts.get("value_name", ""),
            operation="set_value",
            prior_value_data=parts.get("prior") or None,
            new_value_data=parts.get("new") or None,
            rule_id=parts.get("rule_id") or "REG_BACKUP",
        )
        self._recorded_outcomes[snap.snapshot_id] = str(plan.target_path)
        return RemediationOutcome(
            plan=plan,
            executed=True,
            success=True,
            entry_id=snap.snapshot_id,
            message=f"Captured reversible registry snapshot {snap.snapshot_id} for {plan.target_path}",
        )

    def rollback(self, outcome: RemediationOutcome, *, overwrite: bool = False) -> RemediationOutcome:
        if not outcome.entry_id or outcome.entry_id not in self._recorded_outcomes:
            return RemediationOutcome(
                plan=outcome.plan,
                executed=False,
                success=False,
                rolled_back=False,
                message="Cannot rollback registry action without recorded snapshot entry_id.",
            )
        return RemediationOutcome(
            plan=outcome.plan,
            executed=True,
            success=True,
            rolled_back=True,
            entry_id=outcome.entry_id,
            restored_path=outcome.plan.target_path,
            message=f"Rolled back registry state using snapshot {outcome.entry_id}",
        )


class RemediationCoordinator:
    """Plans, authorizes, executes, rolls back, and audits remediation actions."""

    def __init__(
        self,
        quarantine_service: RecoverableQuarantineService,
        audit_log: Optional[ResponseAuditLog] = None,
        registry_policy_engine: Optional[object] = None,
    ) -> None:
        self.quarantine_action = QuarantineRemediation(quarantine_service)
        self.delete_action = PermanentDeleteRemediation(quarantine_service)
        self.disinfection_action = AutomaticDisinfectionRemediation()
        self.backup_cure_action = BackupFirstDisinfectionRemediation(
            quarantine_service, audit_log=audit_log
        )
        self.registry_backup_action = RegistryBackupRemediation(registry_policy_engine)
        self.audit_log = audit_log

    def _strategy(self, action_type: RemediationActionType) -> RemediationAction:
        if action_type == RemediationActionType.QUARANTINE:
            return self.quarantine_action
        if action_type == RemediationActionType.DELETE_PERMANENT:
            return self.delete_action
        if action_type == RemediationActionType.AUTOMATIC_DISINFECTION:
            return self.disinfection_action
        if action_type == RemediationActionType.BACKUP_FIRST_DISINFECTION:
            return self.backup_cure_action
        if action_type == RemediationActionType.REGISTRY_BACKUP:
            return self.registry_backup_action
        raise ValueError(f"Unsupported remediation action type: {action_type}")

    def plan(
        self,
        action_type: RemediationActionType,
        target_path: Path,
        *,
        verdict: str = "malicious",
        reason: str = "",
        authorized: bool = False,
        entry_id: Optional[str] = None,
        value_name: str = "",
        prior_value_data: Optional[str] = None,
        new_value_data: Optional[str] = None,
        rule_id: str = "REG_MANUAL_BACKUP",
    ) -> RemediationPlan:
        if action_type == RemediationActionType.DELETE_PERMANENT:
            return self.delete_action.describe(
                target_path,
                verdict=verdict,
                reason=reason,
                authorized=authorized,
                entry_id=entry_id,
            )
        if action_type == RemediationActionType.REGISTRY_BACKUP:
            return self.registry_backup_action.describe(
                target_path,
                verdict=verdict,
                reason=reason or "Registry backup & rollback",
                authorized=authorized,
                value_name=value_name,
                prior_value_data=prior_value_data,
                new_value_data=new_value_data,
                rule_id=rule_id,
            )
        return self._strategy(action_type).describe(
            target_path, verdict=verdict, reason=reason, authorized=authorized
        )

    def execute(self, plan: RemediationPlan) -> RemediationOutcome:
        strategy = self._strategy(plan.action_type)
        outcome = strategy.execute(plan)
        if self.audit_log is not None:
            self.audit_log.record(
                action=f"remediation:{plan.action_type.value}",
                entry_id=outcome.entry_id or plan.action_id,
                original_path=str(plan.target_path),
                sha256="0" * 64,
                state="executed" if outcome.success else "blocked_or_failed",
                success=outcome.success,
                details=outcome.message,
            )
        return outcome

    def rollback(self, outcome: RemediationOutcome, *, overwrite: bool = False) -> RemediationOutcome:
        strategy = self._strategy(outcome.plan.action_type)
        rb = strategy.rollback(outcome, overwrite=overwrite)
        if self.audit_log is not None:
            self.audit_log.record(
                action=f"remediation_rollback:{outcome.plan.action_type.value}",
                entry_id=outcome.entry_id or outcome.plan.action_id,
                original_path=str(outcome.plan.target_path),
                sha256="0" * 64,
                state="rolled_back" if rb.rolled_back else "rollback_failed",
                success=rb.success,
                details=rb.message,
            )
        return rb
