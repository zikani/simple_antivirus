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


class RemediationCoordinator:
    """Plans, authorizes, executes, rolls back, and audits remediation actions."""

    def __init__(
        self,
        quarantine_service: RecoverableQuarantineService,
        audit_log: Optional[ResponseAuditLog] = None,
    ) -> None:
        self.quarantine_action = QuarantineRemediation(quarantine_service)
        self.delete_action = PermanentDeleteRemediation(quarantine_service)
        self.disinfection_action = AutomaticDisinfectionRemediation()
        self.audit_log = audit_log

    def _strategy(self, action_type: RemediationActionType) -> RemediationAction:
        if action_type == RemediationActionType.QUARANTINE:
            return self.quarantine_action
        if action_type == RemediationActionType.DELETE_PERMANENT:
            return self.delete_action
        if action_type == RemediationActionType.AUTOMATIC_DISINFECTION:
            return self.disinfection_action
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
    ) -> RemediationPlan:
        if action_type == RemediationActionType.DELETE_PERMANENT:
            return self.delete_action.describe(
                target_path,
                verdict=verdict,
                reason=reason,
                authorized=authorized,
                entry_id=entry_id,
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
