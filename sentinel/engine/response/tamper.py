"""Self-integrity monitoring, tamper detection, and LKG repair for Sentinel security components."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import RecoverableQuarantineService


@dataclass(frozen=True)
class ComponentIntegrity:
    component: str
    healthy: bool
    repaired: bool = False
    detail: str = ""


@dataclass(frozen=True)
class IntegrityReport:
    healthy: bool
    checked_at: str
    components: list[ComponentIntegrity] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    repaired_components: list[str] = field(default_factory=list)


class TamperGuard:
    """Verifies tamper resistance of protected Sentinel storage, audit logs, definitions, and policy."""

    def __init__(
        self,
        *,
        definition_store: Optional[DefinitionStore] = None,
        quarantine_service: Optional[RecoverableQuarantineService] = None,
        audit_log: Optional[ResponseAuditLog] = None,
        policy_path: Optional[Path] = None,
        lkg_dir: Optional[Path] = None,
    ) -> None:
        self.definition_store = definition_store
        self.quarantine_service = quarantine_service
        self.audit_log = audit_log or (
            quarantine_service.audit if quarantine_service is not None else None
        )
        self.policy_path = Path(policy_path) if policy_path is not None else None
        self.lkg_dir = lkg_dir or (
            (definition_store.db_path.parent / "definitions_lkg")
            if definition_store is not None
            else None
        )

    def _check_definitions(self, *, repair: bool) -> ComponentIntegrity:
        if self.definition_store is None:
            return ComponentIntegrity(
                component="definitions_store",
                healthy=True,
                detail="No definition store configured",
            )
        db_path = Path(self.definition_store.db_path)
        if db_path.is_symlink():
            return ComponentIntegrity(
                component="definitions_store",
                healthy=False,
                detail=f"Refusing symlinked definitions database: {db_path}",
            )

        integrity_ok = False
        err_msg = ""
        if db_path.exists():
            try:
                with closing(sqlite3.connect(str(db_path), timeout=5.0)) as conn:
                    row = conn.execute("PRAGMA quick_check").fetchone()
                    if row and str(row[0]).lower() == "ok":
                        _ = conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                        integrity_ok = True
                    else:
                        err_msg = f"PRAGMA quick_check returned {row!r}"
            except Exception as exc:
                err_msg = str(exc)
        else:
            err_msg = f"Definitions database missing: {db_path}"

        if integrity_ok:
            return ComponentIntegrity(
                component="definitions_store",
                healthy=True,
                detail=f"Definitions DB healthy (version={self.definition_store.version})",
            )

        if repair and self.lkg_dir is not None:
            try:
                updater = DefinitionUpdater(
                    self.definition_store,
                    backup_dir=self.lkg_dir,
                )
                if updater.restore_last_known_good():
                    self.definition_store.clear_caches()
                    return ComponentIntegrity(
                        component="definitions_store",
                        healthy=True,
                        repaired=True,
                        detail=f"Restored definitions from LKG after fault ({err_msg})",
                    )
            except Exception as repair_exc:
                err_msg = f"{err_msg}; LKG repair failed: {repair_exc}"

        return ComponentIntegrity(
            component="definitions_store",
            healthy=False,
            detail=err_msg or "Definitions store verification failed",
        )

    def _check_quarantine(self) -> ComponentIntegrity:
        if self.quarantine_service is None:
            return ComponentIntegrity(
                component="quarantine_vault",
                healthy=True,
                detail="No quarantine service configured",
            )
        try:
            self.quarantine_service.verify_vault_security()
            return ComponentIntegrity(
                component="quarantine_vault",
                healthy=True,
                detail="Quarantine vault ACLs, keys, and ownership verified",
            )
        except Exception as exc:
            return ComponentIntegrity(
                component="quarantine_vault",
                healthy=False,
                detail=f"Quarantine vault security check failed: {exc}",
            )

    def _check_audit_chain(self) -> ComponentIntegrity:
        if self.audit_log is None:
            return ComponentIntegrity(
                component="audit_log",
                healthy=True,
                detail="No audit journal configured",
            )
        if self.audit_log.db_path.is_symlink():
            return ComponentIntegrity(
                component="audit_log",
                healthy=False,
                detail=f"Refusing symlinked audit journal: {self.audit_log.db_path}",
            )
        try:
            ok, reason = self.audit_log.verify_chain()
            return ComponentIntegrity(
                component="audit_log",
                healthy=ok,
                detail="Audit hash chain intact" if ok else (reason or "Audit chain invalid"),
            )
        except Exception as exc:
            return ComponentIntegrity(
                component="audit_log",
                healthy=False,
                detail=f"Audit journal verification error: {exc}",
            )

    def _check_policy_file(self) -> ComponentIntegrity:
        if self.policy_path is None:
            return ComponentIntegrity(
                component="policy_config",
                healthy=True,
                detail="No policy file configured",
            )
        if self.policy_path.is_symlink():
            return ComponentIntegrity(
                component="policy_config",
                healthy=False,
                detail=f"Refusing symlinked policy file: {self.policy_path}",
            )
        if not self.policy_path.exists():
            return ComponentIntegrity(
                component="policy_config",
                healthy=False,
                detail=f"Policy file missing: {self.policy_path}",
            )
        try:
            parsed = json.loads(self.policy_path.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                return ComponentIntegrity(
                    component="policy_config",
                    healthy=False,
                    detail="Policy config root is not a JSON object",
                )
            return ComponentIntegrity(
                component="policy_config",
                healthy=True,
                detail="Policy file valid",
            )
        except Exception as exc:
            return ComponentIntegrity(
                component="policy_config",
                healthy=False,
                detail=f"Policy file verification failed: {exc}",
            )

    def verify(self, *, repair: bool = False) -> IntegrityReport:
        """Inspect protected components for tampering or corruption and optionally repair LKG."""
        checks = [
            self._check_definitions(repair=repair),
            self._check_quarantine(),
            self._check_audit_chain(),
            self._check_policy_file(),
        ]
        issues = [f"{c.component}: {c.detail}" for c in checks if not c.healthy]
        repaired = [c.component for c in checks if c.repaired]
        return IntegrityReport(
            healthy=(len(issues) == 0),
            checked_at=datetime.now(timezone.utc).isoformat(),
            components=checks,
            issues=issues,
            repaired_components=repaired,
        )
