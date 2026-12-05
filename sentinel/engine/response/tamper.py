"""Self-integrity monitoring, tamper protection lock, hardened ACLs, and LKG repair for Sentinel."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from sentinel.engine.errors import SentinelEngineError
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import RecoverableQuarantineService

# Matches Windows Defender service/registry DACL hardening:
# - SYSTEM (SY) and Builtin Administrators (BA) hold Generic All (GA)
# - Everyone (WD) and Users (BU) are explicitly denied WriteDAC, WriteOwner, Create/Delete/Stop/Pause (WDWOCCDCRPWP)
DEFENDER_HARDENED_SERVICE_SDDL = (
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(D;;WDWOCCDCRPWP;;;WD)(D;;WDWOCCDCRPWP;;;BU)"
)


class TamperLockError(SentinelEngineError, PermissionError):
    """Raised when an operation is blocked by AV tamper protection or invalid passphrase."""


def generate_windows_hardened_sddl(*, allow_interactive_read: bool = True) -> str:
    """Return a Defender-grade Windows SDDL DACL blocking stop/delete/DACL-edit by non-admins."""
    if allow_interactive_read:
        return DEFENDER_HARDENED_SERVICE_SDDL + "(A;;GR;;;AU)"
    return DEFENDER_HARDENED_SERVICE_SDDL


def verify_windows_sddl(sddl: str) -> tuple[bool, list[str]]:
    """Verify that a Windows SDDL policy enforces SYSTEM/Admin control and denies Everyone/Users tamper."""
    issues: list[str] = []
    normalized = (sddl or "").strip()
    if not normalized.startswith("D:"):
        issues.append("SDDL missing discretionary ACL (D:) prefix")
    if "(A;;GA;;;SY)" not in normalized:
        issues.append("SDDL missing SYSTEM full-control ACE")
    if "(A;;GA;;;BA)" not in normalized:
        issues.append("SDDL missing Builtin Administrators full-control ACE")
    if "(D;;" not in normalized or ";;;WD)" not in normalized:
        issues.append("SDDL missing explicit Everyone (WD) tamper-deny ACE")
    if "WD" in normalized and "WDWO" not in normalized:
        issues.append("SDDL missing Write-DACL/Write-Owner deny rights")
    return len(issues) == 0, issues


class TamperProtectionLock:
    """PBKDF2-HMAC-SHA256 admin lock protecting AV pause, exclusion changes, and uninstall."""

    _ITERATIONS = 200_000
    _MAX_FAILURES_BEFORE_LOCKOUT = 5
    _LOCKOUT_SECONDS = 30.0

    def __init__(self, state_path: Optional[Path] = None) -> None:
        self.state_path = Path(state_path) if state_path is not None else None
        self._enabled = False
        self._salt_hex = ""
        self._hash_hex = ""
        self._iterations = self._ITERATIONS
        self._failed_attempts = 0
        self._locked_until_monotonic = 0.0
        self._load()

    def _load(self) -> None:
        if self.state_path is None or not self.state_path.exists() or self.state_path.is_symlink():
            return
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, dict):
            return
        self._enabled = bool(raw.get("enabled", False))
        self._salt_hex = str(raw.get("salt_hex", ""))
        self._hash_hex = str(raw.get("hash_hex", ""))
        self._iterations = max(100_000, int(raw.get("iterations", self._ITERATIONS)))

    def _save(self) -> None:
        if self.state_path is None:
            return
        if self.state_path.is_symlink():
            raise TamperLockError(f"Refusing symlinked tamper lock state file: {self.state_path}")
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "enabled": self._enabled,
            "salt_hex": self._salt_hex,
            "hash_hex": self._hash_hex,
            "iterations": self._iterations,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    @property
    def is_enabled(self) -> bool:
        return self._enabled and bool(self._salt_hex) and bool(self._hash_hex)

    @property
    def is_locked_out(self) -> bool:
        return time.monotonic() < self._locked_until_monotonic

    @property
    def failed_attempts(self) -> int:
        return self._failed_attempts

    @staticmethod
    def _derive(passphrase: str, salt: bytes, iterations: int) -> str:
        return hashlib.pbkdf2_hmac(
            "sha256",
            passphrase.encode("utf-8"),
            salt,
            iterations,
        ).hex()

    def enable(self, passphrase: str) -> None:
        """Enable tamper lock protected by a strong passphrase (min 8 chars)."""
        if not isinstance(passphrase, str) or len(passphrase.strip()) < 8:
            raise ValueError("Tamper protection passphrase must be at least 8 characters")
        salt = secrets.token_bytes(16)
        self._salt_hex = salt.hex()
        self._iterations = self._ITERATIONS
        self._hash_hex = self._derive(passphrase, salt, self._iterations)
        self._enabled = True
        self._failed_attempts = 0
        self._locked_until_monotonic = 0.0
        self._save()

    def verify_passphrase(self, passphrase: Optional[str]) -> bool:
        """Constant-time passphrase check with brute-force lockout backoff."""
        if not self.is_enabled:
            return True
        now = time.monotonic()
        if now < self._locked_until_monotonic:
            return False
        if not isinstance(passphrase, str) or not passphrase:
            self._failed_attempts += 1
            if self._failed_attempts >= self._MAX_FAILURES_BEFORE_LOCKOUT:
                self._locked_until_monotonic = now + self._LOCKOUT_SECONDS
            return False

        try:
            salt = bytes.fromhex(self._salt_hex)
        except ValueError:
            return False
        candidate = self._derive(passphrase, salt, self._iterations)
        if hmac.compare_digest(candidate, self._hash_hex):
            self._failed_attempts = 0
            self._locked_until_monotonic = 0.0
            return True

        self._failed_attempts += 1
        if self._failed_attempts >= self._MAX_FAILURES_BEFORE_LOCKOUT:
            self._locked_until_monotonic = now + self._LOCKOUT_SECONDS
        return False

    def require_authorized(self, passphrase: Optional[str], *, action: str = "modify protection") -> None:
        """Fail closed unless tamper protection is disabled or the passphrase verifies cleanly."""
        if not self.is_enabled:
            return
        if self.is_locked_out:
            raise TamperLockError(
                f"Tamper protection temporarily locked out after repeated failures (action={action})"
            )
        if not self.verify_passphrase(passphrase):
            raise TamperLockError(
                f"Tamper protection blocked unauthorized attempt to {action}"
            )

    def disable(self, passphrase: str) -> bool:
        """Disable tamper protection only after verifying the current passphrase."""
        self.require_authorized(passphrase, action="disable tamper protection")
        self._enabled = False
        self._salt_hex = ""
        self._hash_hex = ""
        self._failed_attempts = 0
        self._locked_until_monotonic = 0.0
        self._save()
        return True

    def status(self) -> dict[str, object]:
        return {
            "enabled": self.is_enabled,
            "locked_out": self.is_locked_out,
            "failed_attempts": self._failed_attempts,
            "sddl": generate_windows_hardened_sddl(),
        }


class SentinelRuntimeIntegrityManifest:
    """Captures and verifies SHA-256 checksums of critical engine & native protocol modules."""

    DEFAULT_RELATIVE_PATHS = (
        "sentinel/engine/api.py",
        "sentinel/engine/orchestrator.py",
        "sentinel/engine/response/tamper.py",
        "sentinel/engine/response/quarantine.py",
        "sentinel/engine/integrations/windows_service.py",
        "native/sentinel_service/include/sentinel_protocol.h",
        "native/sentinel_minifilter/include/minifilter_protocol.h",
    )

    @staticmethod
    def hash_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @classmethod
    def capture(cls, root: Path, paths: Optional[Iterable[Path | str]] = None) -> dict[str, str]:
        """Compute canonical SHA-256 digests for protected Sentinel code & headers."""
        root_path = Path(root)
        targets = list(paths) if paths is not None else list(cls.DEFAULT_RELATIVE_PATHS)
        manifest: dict[str, str] = {}
        for item in targets:
            p = Path(item)
            abs_path = p if p.is_absolute() else (root_path / p)
            key = str(item)
            if abs_path.is_symlink() or not abs_path.is_file():
                continue
            manifest[key] = cls.hash_file(abs_path)
        return manifest

    @classmethod
    def verify(cls, root: Path, expected: dict[str, str]) -> tuple[bool, list[str]]:
        """Verify live runtime files against an expected SHA-256 manifest."""
        root_path = Path(root)
        mismatches: list[str] = []
        for rel_or_abs, expected_sha in expected.items():
            p = Path(rel_or_abs)
            abs_path = p if p.is_absolute() else (root_path / p)
            if abs_path.is_symlink():
                mismatches.append(f"symlinked protected module: {rel_or_abs}")
                continue
            if not abs_path.is_file():
                mismatches.append(f"missing protected module: {rel_or_abs}")
                continue
            actual_sha = cls.hash_file(abs_path)
            if not hmac.compare_digest(actual_sha, expected_sha):
                mismatches.append(f"modified protected module: {rel_or_abs}")
        return len(mismatches) == 0, mismatches


class ServiceWatchdogMonitor:
    """Tracks heartbeat liveness across AV daemons and detects forced/unexpected kills."""

    def __init__(self, *, max_stale_seconds: float = 30.0) -> None:
        self.max_stale_seconds = max(1.0, float(max_stale_seconds))
        self._heartbeats: dict[str, float] = {}
        self._unexpected_stops: dict[str, int] = {}

    def register_service(self, name: str) -> None:
        self._heartbeats[name] = time.monotonic()

    def heartbeat(self, name: str) -> None:
        self._heartbeats[name] = time.monotonic()

    def record_unexpected_stop(self, name: str) -> None:
        self._unexpected_stops[name] = self._unexpected_stops.get(name, 0) + 1

    def check_health(self, *, now_monotonic: Optional[float] = None) -> tuple[bool, list[str]]:
        now = time.monotonic() if now_monotonic is None else float(now_monotonic)
        issues: list[str] = []
        for name, ts in self._heartbeats.items():
            age = now - ts
            if age > self.max_stale_seconds:
                issues.append(f"service '{name}' missed heartbeat ({age:.1f}s > {self.max_stale_seconds:.1f}s)")
        for name, count in self._unexpected_stops.items():
            if count > 0:
                issues.append(f"service '{name}' recorded {count} unexpected termination event(s)")
        return len(issues) == 0, issues

    def status(self) -> dict[str, object]:
        ok, issues = self.check_health()
        return {
            "healthy": ok,
            "monitored_services": sorted(self._heartbeats.keys()),
            "unexpected_stops": dict(self._unexpected_stops),
            "issues": issues,
        }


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
    """Verifies tamper resistance of protected Sentinel storage, runtime modules, audit logs, and policy."""

    def __init__(
        self,
        *,
        definition_store: Optional[DefinitionStore] = None,
        quarantine_service: Optional[RecoverableQuarantineService] = None,
        audit_log: Optional[ResponseAuditLog] = None,
        policy_path: Optional[Path] = None,
        lkg_dir: Optional[Path] = None,
        runtime_root: Optional[Path] = None,
        expected_manifest: Optional[dict[str, str]] = None,
        tamper_lock: Optional[TamperProtectionLock] = None,
        watchdog: Optional[ServiceWatchdogMonitor] = None,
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
        self.runtime_root = Path(runtime_root) if runtime_root is not None else None
        self.expected_manifest = dict(expected_manifest) if expected_manifest is not None else None
        self.tamper_lock = tamper_lock
        self.watchdog = watchdog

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

    def _check_runtime_integrity(self) -> ComponentIntegrity:
        if self.expected_manifest is None:
            return ComponentIntegrity(
                component="runtime_integrity",
                healthy=True,
                detail="No runtime manifest baseline configured",
            )
        root = self.runtime_root or Path.cwd()
        ok, mismatches = SentinelRuntimeIntegrityManifest.verify(root, self.expected_manifest)
        return ComponentIntegrity(
            component="runtime_integrity",
            healthy=ok,
            detail="Runtime module manifest verified" if ok else "; ".join(mismatches),
        )

    def _check_tamper_lock_and_sddl(self) -> ComponentIntegrity:
        if self.tamper_lock is None:
            return ComponentIntegrity(
                component="tamper_lock",
                healthy=True,
                detail="No tamper lock instance configured",
            )
        if self.tamper_lock.state_path is not None and self.tamper_lock.state_path.is_symlink():
            return ComponentIntegrity(
                component="tamper_lock",
                healthy=False,
                detail=f"Refusing symlinked tamper lock file: {self.tamper_lock.state_path}",
            )
        sddl_ok, sddl_issues = verify_windows_sddl(generate_windows_hardened_sddl())
        if not sddl_ok:
            return ComponentIntegrity(
                component="tamper_lock",
                healthy=False,
                detail="; ".join(sddl_issues),
            )
        return ComponentIntegrity(
            component="tamper_lock",
            healthy=True,
            detail=f"Tamper lock active={self.tamper_lock.is_enabled}, hardened SDDL verified",
        )

    def _check_watchdog(self) -> ComponentIntegrity:
        if self.watchdog is None:
            return ComponentIntegrity(
                component="service_watchdog",
                healthy=True,
                detail="No service watchdog configured",
            )
        ok, issues = self.watchdog.check_health()
        return ComponentIntegrity(
            component="service_watchdog",
            healthy=ok,
            detail="All service heartbeats active" if ok else "; ".join(issues),
        )

    def verify(self, *, repair: bool = False) -> IntegrityReport:
        """Inspect protected components for tampering or corruption and optionally repair LKG."""
        checks = [
            self._check_definitions(repair=repair),
            self._check_quarantine(),
            self._check_audit_chain(),
            self._check_policy_file(),
            self._check_runtime_integrity(),
            self._check_tamper_lock_and_sddl(),
            self._check_watchdog(),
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

