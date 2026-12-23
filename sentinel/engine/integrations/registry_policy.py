"""Audit-first, versioned Windows Registry protection engine and simulator.

Replaces brittle substring marker lists with structured, operation-specific,
hive-constrained, process-aware rules featuring provenance, expiry checking,
deterministic precedence/conflict resolution, reversible rollback snapshots,
and a simulator for testing benign vs. malicious registry workloads.

Default operating mode is strictly ``audit_only`` (``enforce_mode=False``):
kernel blocking is disabled by default.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import re
import threading
import uuid
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional, Sequence

REGISTRY_POLICY_VERSION = "2.0.0"

_DEFAULT_TRUSTED_PROCESSES = frozenset(
    {
        "services.exe",
        "svchost.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
        "msiexec.exe",
        "sentinelservice.exe",
        "sentinel.exe",
    }
)

_TRUSTED_SYSTEM_PATH_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\servicing\\",
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\servicing\\",
    "c:\\program files\\sentinel\\",
    "c:\\program files (x86)\\sentinel\\",
    "\\program files\\sentinel\\",
    "\\program files (x86)\\sentinel\\",
    "/opt/sentinel/",
    "/usr/libexec/sentinel/",
)

_UNTRUSTED_PATH_MARKERS = (
    "\\temp\\",
    "\\tmp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\appdata\\local\\temp\\",
    "/tmp/",  # nosec B108 - detection marker, not a filesystem destination
)


def _normalize_image_path(image_path: str) -> str:
    norm = (image_path or "").replace("/", "\\").strip().lower()
    for prefix in ("\\\\?\\", "\\??\\"):
        if norm.startswith(prefix):
            norm = norm[len(prefix) :]
    return norm


def _is_verified_trusted_process(
    process_name: str,
    signer_status: str,
    allowed_basenames: frozenset[str] | set[str],
) -> bool:
    """Require basename match, verified signature, and trusted system install path."""
    proc_base = _proc_basename(process_name)
    if not proc_base or proc_base not in {p.lower() for p in allowed_basenames}:
        return False
    if (signer_status or "").strip().lower() != "signed_verified":
        return False
    norm = _normalize_image_path(process_name)
    if not norm or any(marker in norm for marker in _UNTRUSTED_PATH_MARKERS):
        return False
    if norm.startswith(("c:\\", "\\windows\\", "\\program files\\")):
        return any(norm.startswith(prefix) for prefix in _TRUSTED_SYSTEM_PATH_PREFIXES)
    unix_norm = (process_name or "").replace("\\", "/").strip().lower()
    return any(unix_norm.startswith(prefix) for prefix in ("/opt/sentinel/", "/usr/libexec/sentinel/"))


class RegistryOperation(str, Enum):
    CREATE_KEY = "create_key"
    OPEN_KEY = "open_key"
    SET_VALUE = "set_value"
    DELETE_VALUE = "delete_value"
    DELETE_KEY = "delete_key"
    RENAME_KEY = "rename_key"
    SET_SECURITY = "set_security"
    RESTORE_KEY = "restore_key"


@dataclass(frozen=True)
class RegistryOperationContract:
    """Explicit Windows CmRegisterCallbackEx contract row for one registry operation."""

    operation: str
    pre_notify_class: str
    post_notify_class: str
    metadata_fields: tuple[str, ...]
    default_mode: str
    block_capable: bool
    rollback_supported: bool
    callback_validation_status: str = "implemented_not_validated"
    irql_limit: str = "APC_LEVEL"
    transaction_semantics: str = "audit_only_commit_unvalidated"
    failure_behavior: str = "fail_open_audit_log_only"
    altitude_requirement: str = "TBD_MICROSOFT_ASSIGNED_ALTITUDE"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["metadata_fields"] = list(self.metadata_fields)
        return data


REGISTRY_OPERATION_CONTRACTS: tuple[RegistryOperationContract, ...] = (
    RegistryOperationContract(
        operation=RegistryOperation.CREATE_KEY.value,
        pre_notify_class="RegNtPreCreateKeyEx",
        post_notify_class="RegNtPostCreateKeyEx",
        metadata_fields=("hive", "key_path", "process_generation", "signer_status"),
        default_mode="audit_only",
        block_capable=True,
        rollback_supported=True,
    ),
    RegistryOperationContract(
        operation=RegistryOperation.OPEN_KEY.value,
        pre_notify_class="RegNtPreOpenKeyEx",
        post_notify_class="RegNtPostOpenKeyEx",
        metadata_fields=("hive", "key_path", "process_generation", "signer_status"),
        default_mode="audit_only",
        block_capable=False,
        rollback_supported=False,
    ),
    RegistryOperationContract(
        operation=RegistryOperation.SET_VALUE.value,
        pre_notify_class="RegNtPreSetValueKey",
        post_notify_class="RegNtPostSetValueKey",
        metadata_fields=("hive", "key_path", "value_name", "value_type", "value_data", "prior_value_data", "process_generation"),
        default_mode="audit_only",
        block_capable=True,
        rollback_supported=True,
    ),
    RegistryOperationContract(
        operation=RegistryOperation.DELETE_VALUE.value,
        pre_notify_class="RegNtPreDeleteValueKey",
        post_notify_class="RegNtPostDeleteValueKey",
        metadata_fields=("hive", "key_path", "value_name", "value_type", "prior_value_data", "process_generation"),
        default_mode="audit_only",
        block_capable=True,
        rollback_supported=True,
    ),
    RegistryOperationContract(
        operation=RegistryOperation.DELETE_KEY.value,
        pre_notify_class="RegNtPreDeleteKey",
        post_notify_class="RegNtPostDeleteKey",
        metadata_fields=("hive", "key_path", "security_descriptor", "process_generation"),
        default_mode="audit_only",
        block_capable=True,
        rollback_supported=True,
    ),
    RegistryOperationContract(
        operation=RegistryOperation.RENAME_KEY.value,
        pre_notify_class="RegNtPreRenameKey",
        post_notify_class="RegNtPostRenameKey",
        metadata_fields=("hive", "key_path", "new_key_path", "process_generation"),
        default_mode="audit_only",
        block_capable=True,
        rollback_supported=True,
    ),
    RegistryOperationContract(
        operation=RegistryOperation.SET_SECURITY.value,
        pre_notify_class="RegNtPreSetKeySecurity",
        post_notify_class="RegNtPostSetKeySecurity",
        metadata_fields=("hive", "key_path", "security_descriptor", "process_generation"),
        default_mode="audit_only",
        block_capable=True,
        rollback_supported=True,
    ),
    RegistryOperationContract(
        operation=RegistryOperation.RESTORE_KEY.value,
        pre_notify_class="RegNtPreRestoreKey",
        post_notify_class="RegNtPostRestoreKey",
        metadata_fields=("hive", "key_path", "process_generation", "signer_status"),
        default_mode="audit_only",
        block_capable=True,
        rollback_supported=True,
    ),
)


def get_registry_operation_contracts() -> list[dict[str, Any]]:
    """Return the machine-readable registry operation contract table."""
    return [c.to_dict() for c in REGISTRY_OPERATION_CONTRACTS]


REGISTRY_PROTECTION_SCOPE: dict[str, Any] = {
    "policy_version": REGISTRY_POLICY_VERSION,
    "default_mode": "audit_only",
    "kernel_enforcement_enabled": False,
    "broad_system_wide_blocking_permitted": False,
    "protected_categories": (
        {
            "category": "sentinel_self_defense",
            "rule_ids": ("REG_SELF_DEFENSE_SERVICE", "REG_SELF_DEFENSE_CONFIG"),
            "rationale": "Prevent unauthorized disabling or tampering of Sentinel service, driver, and policy keys.",
            "threat_actor_assumption": "Unelevated or rogue untrusted process attempting security-product tamper (T1562.001).",
        },
        {
            "category": "defender_policy_tamper",
            "rule_ids": ("REG_DEFENDER_DISABLE_TAMPER",),
            "rationale": "Alert-only visibility on tampering with built-in OS protection switches.",
            "threat_actor_assumption": "Post-exploitation defense evasion disabling real-time monitoring (T1562.001).",
        },
        {
            "category": "execution_hijack_and_recovery_inhibition",
            "rule_ids": ("REG_IFEO_DEBUGGER_HIJACK", "REG_LSA_SECURITY_PACKAGES", "REG_SAFEBOOT_TAMPER", "REG_WINLOGON_SHELL_USERINIT"),
            "rationale": "Narrowly scoped high-signal persistence and recovery-inhibition keys.",
            "threat_actor_assumption": "Persistence or safe-mode sabotage (T1546.012, T1547.004, T1547.005, T1562.001).",
        },
        {
            "category": "autorun_and_service_persistence",
            "rule_ids": ("REG_AUTORUN_HIGH_RISK_PAYLOAD", "REG_AUTORUN_PERSISTENCE", "REG_COM_CLSID_HIJACK", "REG_SERVICE_CREATION_OR_IMAGEPATH"),
            "rationale": "Audit/alert telemetry for untrusted persistence writes; never blanket-block Run/Services keys.",
            "threat_actor_assumption": "Untrusted installer or malware establishing logon/service persistence (T1547.001, T1543.003).",
        },
    ),
    "explicit_exclusions": (
        "Read-only RegNtPreOpenKeyEx / RegNtPostOpenKeyEx operations are never blocked.",
        "Signed verified system installers under canonical System32/SysWOW64/Servicing paths are evaluated via path+signer, never basename alone.",
        "General HKCU application settings, MRU keys, and non-security OS configuration are out of scope.",
    ),
    "validation_gate": "Kernel CmRegisterCallbackEx enforcement remains disabled pending independent Windows VM validation and rollback testing.",
}


def get_registry_threat_model() -> dict[str, Any]:
    """Return a JSON-serializable summary of the narrow registry protection scope and threat model."""
    return {
        "policy_version": REGISTRY_PROTECTION_SCOPE["policy_version"],
        "default_mode": REGISTRY_PROTECTION_SCOPE["default_mode"],
        "kernel_enforcement_enabled": REGISTRY_PROTECTION_SCOPE["kernel_enforcement_enabled"],
        "broad_system_wide_blocking_permitted": REGISTRY_PROTECTION_SCOPE["broad_system_wide_blocking_permitted"],
        "protected_categories": [
            {
                **cat,
                "rule_ids": list(cat["rule_ids"]),
            }
            for cat in REGISTRY_PROTECTION_SCOPE["protected_categories"]
        ],
        "explicit_exclusions": list(REGISTRY_PROTECTION_SCOPE["explicit_exclusions"]),
        "validation_gate": REGISTRY_PROTECTION_SCOPE["validation_gate"],
    }


class RegistryHive(str, Enum):
    HKLM = "HKLM"
    HKCU = "HKCU"
    HKCR = "HKCR"
    HKU = "HKU"
    HKCC = "HKCC"
    KERNEL_REGISTRY = "KERNEL_REGISTRY"
    UNKNOWN = "UNKNOWN"


class RegistryRuleAction(str, Enum):
    ALLOW = "allow"
    AUDIT = "audit"
    ALERT = "alert"
    RECOMMEND = "recommend"
    BLOCK = "block"


def normalize_registry_key_path(key_path: str) -> str:
    """Canonicalize a registry key path for consistent rule evaluation (§20.4).

    Normalizes slash direction, collapses redundant separators, resolves safe
    relative ``.``/``..`` traversal segments, removes trailing backslashes,
    and strips null bytes so rules evaluate canonical object identity rather
    than raw string prefixes.
    """
    raw = str(key_path or "").replace("\x00", "").replace("/", "\\").strip()
    if not raw:
        return ""
    leading_backslash = raw.startswith("\\")
    parts: list[str] = []
    for seg in raw.split("\\"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts and parts[-1].lower() not in (
                "registry",
                "hklm",
                "hkcu",
                "hkcr",
                "hku",
                "hkcc",
                "hkey_local_machine",
                "hkey_current_user",
                "hkey_classes_root",
                "hkey_users",
                "hkey_current_config",
            ):
                parts.pop()
            continue
        parts.append(seg)
    if not parts:
        return "\\" if leading_backslash else ""
    prefix = "\\" if leading_backslash else ""
    return prefix + "\\".join(parts)


def normalize_registry_hive(key_path: str, explicit_hive: str = "") -> RegistryHive:
    raw_h = (explicit_hive or "").strip().upper()
    if raw_h in ("HKLM", "HKEY_LOCAL_MACHINE", "MACHINE"):
        return RegistryHive.HKLM
    if raw_h in ("HKCU", "HKEY_CURRENT_USER", "USER"):
        return RegistryHive.HKCU
    if raw_h in ("HKCR", "HKEY_CLASSES_ROOT"):
        return RegistryHive.HKCR
    if raw_h in ("HKU", "HKEY_USERS"):
        return RegistryHive.HKU
    if raw_h in ("HKCC", "HKEY_CURRENT_CONFIG"):
        return RegistryHive.HKCC

    norm = normalize_registry_key_path(key_path).lower()
    if norm.startswith("\\registry\\machine\\") or norm == "\\registry\\machine" or norm.startswith("hklm\\") or norm.startswith("hkey_local_machine\\"):
        return RegistryHive.HKLM
    if norm.startswith("\\registry\\user\\") or norm == "\\registry\\user":
        return RegistryHive.HKCU if "_classes" not in norm else RegistryHive.HKCR
    if norm.startswith("hkcu\\") or norm.startswith("hkey_current_user\\"):
        return RegistryHive.HKCU
    if norm.startswith("hkcr\\") or norm.startswith("hkey_classes_root\\"):
        return RegistryHive.HKCR
    if norm.startswith("hku\\") or norm.startswith("hkey_users\\"):
        return RegistryHive.HKU
    if norm.startswith("\\registry\\"):
        return RegistryHive.KERNEL_REGISTRY
    return RegistryHive.UNKNOWN


def _is_expired_iso(expires_at: Optional[str], *, now: Optional[datetime] = None) -> bool:
    if not expires_at:
        return False
    try:
        dt = datetime.fromisoformat(str(expires_at).strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ref = now or datetime.now(timezone.utc)
        return ref > dt
    except ValueError:
        return True


def _proc_basename(name: str) -> str:
    if not name or name == "unknown":
        return ""
    return Path(name.replace("\\", "/")).name.lower()


@dataclass(frozen=True)
class RegistryRule:
    """Declarative registry rule with explicit constraints, precedence, and provenance."""

    rule_id: str
    title: str
    key_pattern: str
    operations: tuple[RegistryOperation, ...]
    hive_constraints: tuple[RegistryHive, ...] = (RegistryHive.HKLM, RegistryHive.HKCU, RegistryHive.KERNEL_REGISTRY, RegistryHive.UNKNOWN)
    value_name_pattern: Optional[str] = None
    value_data_pattern: Optional[str] = None
    recommended_action: RegistryRuleAction = RegistryRuleAction.ALERT
    severity: str = "suspicious"
    category: str = "persistence"
    mitre_technique: str = "T1547"
    priority: int = 100  # Lower numeric value = higher precedence
    version: str = "2.0.0"
    provenance: str = "sentinel-curated"
    block_eligible: bool = False
    trusted_process_bypass: bool = True
    process_allowlist: tuple[str, ...] = ()
    process_denylist: tuple[str, ...] = ()
    expires_at: str = ""
    reversible_backup: bool = True
    enabled: bool = True
    rationale: str = ""

    def matches(
        self,
        *,
        hive: RegistryHive,
        key_path: str,
        operation: RegistryOperation,
        value_name: str,
        value_data: str,
        process_name: str,
        signer_status: str = "unknown",
        signer_name: str = "",
        now: Optional[datetime] = None,
    ) -> tuple[bool, bool]:
        """Return ``(matched, skipped_due_to_expiry)``."""
        del signer_name  # Reserved for future publisher pinning rules.
        if not self.enabled:
            return False, False
        if self.expires_at and _is_expired_iso(self.expires_at, now=now):
            return False, True
        if self.operations and operation not in self.operations:
            return False, False
        if self.hive_constraints and hive not in self.hive_constraints:
            # Permit matching HKLM rules against kernel \REGISTRY\MACHINE paths
            if not (hive == RegistryHive.KERNEL_REGISTRY and RegistryHive.HKLM in self.hive_constraints):
                return False, False

        norm_key = normalize_registry_key_path(key_path)
        if not re.search(self.key_pattern, norm_key, re.IGNORECASE):
            return False, False

        if self.value_name_pattern is not None:
            if not re.search(self.value_name_pattern, value_name or "", re.IGNORECASE):
                return False, False

        if self.value_data_pattern is not None:
            if not re.search(self.value_data_pattern, value_data or "", re.IGNORECASE):
                return False, False

        proc_base = _proc_basename(process_name)
        if self.process_denylist and proc_base not in {p.lower() for p in self.process_denylist}:
            return False, False
        if self.process_allowlist:
            allow_set = {p.lower() for p in self.process_allowlist}
            if proc_base in allow_set:
                if self.recommended_action != RegistryRuleAction.ALLOW:
                    if _is_verified_trusted_process(process_name, signer_status, allow_set):
                        return False, False
                else:
                    return True, False
        if (
            self.trusted_process_bypass
            and self.recommended_action != RegistryRuleAction.ALLOW
            and _is_verified_trusted_process(process_name, signer_status, _DEFAULT_TRUSTED_PROCESSES)
        ):
            return False, False

        return True, False


@dataclass(frozen=True)
class RegistryEvaluationDecision:
    matched: bool
    rule_id: str
    title: str
    recommended_action: RegistryRuleAction
    effective_action: RegistryRuleAction
    audit_would_block: bool
    enforce_mode: bool
    severity: str
    category: str
    reason_code: str
    explanation: str
    conflict_explanation: str
    matched_rule_ids: tuple[str, ...] = ()
    mitre_technique: str = ""
    hive: str = ""
    key_path: str = ""
    operation: str = ""
    value_name: str = ""
    reversible_backup: bool = True
    policy_version: str = REGISTRY_POLICY_VERSION
    normalized_event_id: str = ""
    snapshot_id: str = ""
    process_identity_trusted: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["recommended_action"] = self.recommended_action.value
        data["effective_action"] = self.effective_action.value
        data["matched_rule_ids"] = list(self.matched_rule_ids)
        return data


@dataclass(frozen=True)
class RegistryRollbackSnapshot:
    snapshot_id: str
    hive: str
    key_path: str
    value_name: str
    operation: str
    prior_value_data: Optional[str]
    new_value_data: Optional[str]
    captured_at_utc: str
    rule_id: str
    restored: bool = False
    value_type: str = ""
    security_descriptor: str = ""
    new_key_path: str = ""
    restored_at_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_registry_rules() -> list[RegistryRule]:
    """Curated, audit-first starter rule pack grounded in MITRE ATT&CK."""
    write_ops = (
        RegistryOperation.CREATE_KEY,
        RegistryOperation.SET_VALUE,
        RegistryOperation.DELETE_VALUE,
        RegistryOperation.DELETE_KEY,
        RegistryOperation.RENAME_KEY,
        RegistryOperation.SET_SECURITY,
        RegistryOperation.RESTORE_KEY,
    )
    return [
        RegistryRule(
            rule_id="REG_SELF_DEFENSE_SERVICE",
            title="Sentinel native service or minifilter registry key protected",
            key_pattern=r"\\services\\(?:sentinelservice|sentinelminifilter|sentinel_minifilter)(?:\\|$)",
            operations=write_ops,
            hive_constraints=(RegistryHive.HKLM, RegistryHive.KERNEL_REGISTRY, RegistryHive.UNKNOWN),
            recommended_action=RegistryRuleAction.BLOCK,
            severity="critical",
            category="registry_tamper",
            mitre_technique="T1562.001",
            priority=10,
            block_eligible=True,
            trusted_process_bypass=False,
            process_allowlist=("sentinelservice.exe", "msiexec.exe", "trustedinstaller.exe"),
            rationale="Protects Sentinel driver/service registration keys from unauthorized tampering.",
        ),
        RegistryRule(
            rule_id="REG_SELF_DEFENSE_CONFIG",
            title="Sentinel security configuration hive protected",
            key_pattern=r"\\software\\sentinelsecurity(?:\\|$)",
            operations=write_ops,
            hive_constraints=(RegistryHive.HKLM, RegistryHive.HKCU, RegistryHive.KERNEL_REGISTRY, RegistryHive.UNKNOWN),
            recommended_action=RegistryRuleAction.BLOCK,
            severity="critical",
            category="registry_tamper",
            mitre_technique="T1562.001",
            priority=15,
            block_eligible=True,
            trusted_process_bypass=False,
            process_allowlist=("sentinelservice.exe", "sentinel.exe", "msiexec.exe", "trustedinstaller.exe"),
            rationale="Protects Sentinel policy and configuration keys from unprivileged disabling.",
        ),
        RegistryRule(
            rule_id="REG_DEFENDER_DISABLE_TAMPER",
            title="Windows Defender protection policy disabling attempt",
            key_pattern=r"\\software\\(?:policies\\)?microsoft\\windows defender(?:\\real-time protection|\\spyware|\\tamper protection)?$",
            operations=(RegistryOperation.SET_VALUE, RegistryOperation.DELETE_KEY, RegistryOperation.DELETE_VALUE, RegistryOperation.SET_SECURITY),
            value_name_pattern=r"^(?:DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableOnAccessProtection|DisableIOAVProtection)$",
            recommended_action=RegistryRuleAction.ALERT,
            severity="high",
            category="registry_tamper",
            mitre_technique="T1562.001",
            priority=20,
            block_eligible=False,
            rationale="Flags unauthorized tampering with Defender policy switches while keeping host compatible.",
        ),
        RegistryRule(
            rule_id="REG_IFEO_DEBUGGER_HIJACK",
            title="Image File Execution Options (IFEO) debugger hijack",
            key_pattern=r"\\software\\(?:wow6432node\\)?microsoft\\windows nt\\currentversion\\image file execution options\\[^\\]+$",
            operations=(RegistryOperation.SET_VALUE, RegistryOperation.CREATE_KEY),
            value_name_pattern=r"^(?:Debugger|GlobalFlag)$",
            recommended_action=RegistryRuleAction.RECOMMEND,
            severity="critical",
            category="registry_tamper",
            mitre_technique="T1546.012",
            priority=25,
            block_eligible=True,
            rationale="IFEO Debugger entries hijack executable launches for persistence or AV evasion.",
        ),
        RegistryRule(
            rule_id="REG_SILENT_PROCESS_EXIT",
            title="SilentProcessExit monitor persistence hook",
            key_pattern=r"\\software\\microsoft\\windows nt\\currentversion\\silentprocessexit\\[^\\]+$",
            operations=(RegistryOperation.SET_VALUE, RegistryOperation.CREATE_KEY),
            value_name_pattern=r"^(?:MonitorProcess|ReportingMode)$",
            recommended_action=RegistryRuleAction.ALERT,
            severity="high",
            category="persistence",
            mitre_technique="T1546.012",
            priority=30,
            rationale="SilentProcessExit can launch an arbitrary monitor binary on target process exit.",
        ),
        RegistryRule(
            rule_id="REG_WINLOGON_SHELL_USERINIT",
            title="Winlogon Shell or Userinit helper modified",
            key_pattern=r"\\software\\(?:wow6432node\\)?microsoft\\windows nt\\currentversion\\winlogon(?:\\|$)",
            operations=(RegistryOperation.SET_VALUE,),
            value_name_pattern=r"^(?:Shell|Userinit)$",
            recommended_action=RegistryRuleAction.RECOMMEND,
            severity="high",
            category="registry_tamper",
            mitre_technique="T1547.004",
            priority=35,
            block_eligible=True,
            rationale="Modifying Winlogon Shell/Userinit alters user logon execution.",
        ),
        RegistryRule(
            rule_id="REG_LSA_SECURITY_PACKAGES",
            title="LSA authentication or notification package modified",
            key_pattern=r"\\system\\currentcontrolset\\control\\lsa(?:\\|$)",
            operations=(RegistryOperation.SET_VALUE, RegistryOperation.SET_SECURITY),
            value_name_pattern=r"^(?:Security Packages|Notification Packages|Authentication Packages|RunAsPPL)$",
            recommended_action=RegistryRuleAction.ALERT,
            severity="critical",
            category="registry_tamper",
            mitre_technique="T1547.005",
            priority=40,
            rationale="LSA package registration loads DLLs into LSASS and exposes credential material.",
        ),
        RegistryRule(
            rule_id="REG_SAFEBOOT_TAMPER",
            title="SafeBoot configuration deleted or altered",
            key_pattern=r"\\system\\currentcontrolset\\control\\safeboot(?:\\|$)",
            operations=(RegistryOperation.DELETE_KEY, RegistryOperation.DELETE_VALUE, RegistryOperation.RENAME_KEY, RegistryOperation.SET_SECURITY),
            recommended_action=RegistryRuleAction.ALERT,
            severity="high",
            category="registry_tamper",
            mitre_technique="T1562.001",
            priority=45,
            rationale="Ransomware often corrupts SafeBoot keys to block safe-mode recovery.",
        ),
        RegistryRule(
            rule_id="REG_APPINIT_DLLS",
            title="AppInit_DLLs injection key modified",
            key_pattern=r"\\software\\(?:wow6432node\\)?microsoft\\windows nt\\currentversion\\windows(?:\\appinit_dlls|$)",
            operations=(RegistryOperation.SET_VALUE,),
            value_name_pattern=r"^(?:AppInit_DLLs|LoadAppInit_DLLs|RequireSignedAppInit_DLLs)$",
            recommended_action=RegistryRuleAction.ALERT,
            severity="high",
            category="persistence",
            mitre_technique="T1546.010",
            priority=50,
            rationale="AppInit_DLLs forces user-mode DLL loading into GUI processes.",
        ),
        RegistryRule(
            rule_id="REG_AUTORUN_HIGH_RISK_PAYLOAD",
            title="Run/RunOnce autorun entry invokes high-risk script or temp payload",
            key_pattern=r"\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\(?:run|runonce|runservices)(?:ex)?(?:\\|$)",
            operations=(RegistryOperation.SET_VALUE, RegistryOperation.CREATE_KEY),
            value_data_pattern=r"(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|cmd\.exe\s+/c|\\temp\\|\\appdata\\local\\temp\\|/tmp/|https?://)",
            recommended_action=RegistryRuleAction.ALERT,
            severity="high",
            category="persistence",
            mitre_technique="T1547.001",
            priority=55,
            rationale="Autorun entry executes script interpreter, LOLBin, or temporary directory payload.",
        ),
        RegistryRule(
            rule_id="REG_AUTORUN_PERSISTENCE",
            title="Standard Run/RunOnce autorun key modified",
            key_pattern=r"\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\(?:run|runonce|runservices)(?:ex)?(?:\\|$)",
            operations=(RegistryOperation.SET_VALUE,),
            recommended_action=RegistryRuleAction.AUDIT,
            severity="suspicious",
            category="persistence",
            mitre_technique="T1547.001",
            priority=65,
            rationale="Audit-only visibility on standard Run key registrations from untrusted processes.",
        ),
        RegistryRule(
            rule_id="REG_COM_CLSID_HIJACK",
            title="User COM CLSID InprocServer32/LocalServer32 registration",
            key_pattern=r"\\software\\classes\\clsid\\\{[0-9a-f-]{36}\}\\(?:inprocserver32|localserver32)$",
            operations=(RegistryOperation.SET_VALUE, RegistryOperation.CREATE_KEY),
            hive_constraints=(RegistryHive.HKCU, RegistryHive.HKCR, RegistryHive.KERNEL_REGISTRY, RegistryHive.UNKNOWN),
            recommended_action=RegistryRuleAction.AUDIT,
            severity="suspicious",
            category="persistence",
            mitre_technique="T1546.015",
            priority=75,
            rationale="Tracks per-user COM server overrides commonly used for stealthy persistence.",
        ),
        RegistryRule(
            rule_id="REG_SERVICE_CREATION_OR_IMAGEPATH",
            title="Windows Service ImagePath or ServiceDll created/modified",
            key_pattern=r"\\system\\currentcontrolset\\services\\[^\\]+(?:\\parameters)?$",
            operations=(RegistryOperation.CREATE_KEY, RegistryOperation.SET_VALUE),
            recommended_action=RegistryRuleAction.ALERT,
            severity="suspicious",
            category="persistence",
            mitre_technique="T1543.003",
            priority=80,
            rationale="Untrusted creation or ImagePath alteration of system service definitions.",
        ),
    ]


class RegistryPolicyEngine:
    """Evaluates registry operations against curated/versioned rules (audit-only by default)."""

    def __init__(
        self,
        *,
        rules: Optional[Sequence[RegistryRule]] = None,
        enforce_mode: bool = False,
        policy_version: str = REGISTRY_POLICY_VERSION,
        max_snapshots: int = 512,
    ) -> None:
        self._lock = threading.RLock()
        self._rules: list[RegistryRule] = list(rules if rules is not None else default_registry_rules())
        self.enforce_mode = bool(enforce_mode)
        self.policy_version = policy_version
        self._snapshots: deque[RegistryRollbackSnapshot] = deque(maxlen=max(16, int(max_snapshots)))
        self._events_evaluated = 0
        self._audit_hits = 0
        self._would_block_hits = 0
        self._enforced_blocks = 0
        self._allowlisted_hits = 0
        self._expired_rules_skipped = 0

    def add_rule(self, rule: RegistryRule) -> None:
        with self._lock:
            self._rules = [r for r in self._rules if r.rule_id != rule.rule_id]
            self._rules.append(rule)

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self._rules)
            self._rules = [r for r in self._rules if r.rule_id != rule_id]
            return len(self._rules) != before

    def list_rules(self) -> tuple[RegistryRule, ...]:
        with self._lock:
            return tuple(sorted(self._rules, key=lambda r: (r.priority, r.rule_id)))

    def capture_rollback_snapshot(
        self,
        *,
        key_path: str,
        value_name: str,
        operation: str,
        prior_value_data: Optional[str],
        new_value_data: Optional[str],
        rule_id: str,
        hive: Optional[str] = None,
        value_type: str = "",
        security_descriptor: str = "",
        new_key_path: str = "",
    ) -> RegistryRollbackSnapshot:
        snap = RegistryRollbackSnapshot(
            snapshot_id=f"regsnap-{uuid.uuid4().hex[:12]}",
            hive=hive or normalize_registry_hive(key_path).value,
            key_path=key_path,
            value_name=value_name,
            operation=operation,
            prior_value_data=prior_value_data,
            new_value_data=new_value_data,
            captured_at_utc=datetime.now(timezone.utc).isoformat(),
            rule_id=rule_id,
            restored=False,
            value_type=value_type,
            security_descriptor=security_descriptor,
            new_key_path=new_key_path,
            restored_at_utc="",
        )
        with self._lock:
            self._snapshots.append(snap)
        return snap

    def list_rollback_snapshots(self) -> list[RegistryRollbackSnapshot]:
        with self._lock:
            return list(self._snapshots)

    def mark_snapshot_restored(self, snapshot_id: str) -> Optional[RegistryRollbackSnapshot]:
        with self._lock:
            updated_snap: Optional[RegistryRollbackSnapshot] = None
            rebuilt: deque[RegistryRollbackSnapshot] = deque(maxlen=self._snapshots.maxlen)
            for item in self._snapshots:
                if item.snapshot_id == snapshot_id:
                    updated_snap = RegistryRollbackSnapshot(
                        snapshot_id=item.snapshot_id,
                        hive=item.hive,
                        key_path=item.key_path,
                        value_name=item.value_name,
                        operation=item.operation,
                        prior_value_data=item.prior_value_data,
                        new_value_data=item.new_value_data,
                        captured_at_utc=item.captured_at_utc,
                        rule_id=item.rule_id,
                        restored=True,
                        value_type=item.value_type,
                        security_descriptor=item.security_descriptor,
                        new_key_path=item.new_key_path,
                        restored_at_utc=item.restored_at_utc or datetime.now(timezone.utc).isoformat(),
                    )
                    rebuilt.append(updated_snap)
                else:
                    rebuilt.append(item)
            self._snapshots = rebuilt
            return updated_snap

    def evaluate(
        self,
        *,
        key_path: str,
        operation: RegistryOperation | str = RegistryOperation.SET_VALUE,
        value_name: str = "",
        value_data: str = "",
        process_name: str = "",
        signer_status: str = "unknown",
        signer_name: str = "",
        hive: str = "",
        prior_value_data: Optional[str] = None,
        value_type: str = "",
        security_descriptor: str = "",
        new_key_path: str = "",
        normalized_event_id: str = "",
        now: Optional[datetime] = None,
    ) -> RegistryEvaluationDecision:
        try:
            op = (
                operation
                if isinstance(operation, RegistryOperation)
                else RegistryOperation(str(operation).strip().lower())
            )
        except ValueError:
            op = RegistryOperation.SET_VALUE

        resolved_hive = normalize_registry_hive(key_path, hive)
        ref_now = now or datetime.now(timezone.utc)
        proc_trusted = _is_verified_trusted_process(
            process_name, signer_status, _DEFAULT_TRUSTED_PROCESSES
        )

        with self._lock:
            self._events_evaluated += 1
            ordered_rules = sorted(self._rules, key=lambda r: (r.priority, r.rule_id))
            matched_rules: list[RegistryRule] = []
            expired_hits = 0
            for rule in ordered_rules:
                ok, skipped_exp = rule.matches(
                    hive=resolved_hive,
                    key_path=key_path,
                    operation=op,
                    value_name=value_name,
                    value_data=value_data,
                    process_name=process_name,
                    signer_status=signer_status,
                    signer_name=signer_name,
                    now=ref_now,
                )
                if skipped_exp:
                    expired_hits += 1
                if ok:
                    matched_rules.append(rule)
            if expired_hits:
                self._expired_rules_skipped += expired_hits

            if not matched_rules:
                return RegistryEvaluationDecision(
                    matched=False,
                    rule_id="",
                    title="No registry protection rule triggered",
                    recommended_action=RegistryRuleAction.ALLOW,
                    effective_action=RegistryRuleAction.ALLOW,
                    audit_would_block=False,
                    enforce_mode=self.enforce_mode,
                    severity="clean",
                    category="clean",
                    reason_code="no_rule_matched",
                    explanation=f"Permitted registry {op.value} on {key_path}",
                    conflict_explanation="No conflicting or matching rules.",
                    hive=resolved_hive.value,
                    key_path=key_path,
                    operation=op.value,
                    value_name=value_name,
                    policy_version=self.policy_version,
                    normalized_event_id=normalized_event_id,
                    process_identity_trusted=proc_trusted,
                )

            # Precedence: explicit ALLOW overrides non-allow matches when higher/equal priority;
            # otherwise lowest numeric priority wins deterministically.
            selected = matched_rules[0]
            allow_matches = [r for r in matched_rules if r.recommended_action == RegistryRuleAction.ALLOW]
            if allow_matches and allow_matches[0].priority <= selected.priority:
                selected = allow_matches[0]

            if len(matched_rules) > 1:
                others = ", ".join(r.rule_id for r in matched_rules if r.rule_id != selected.rule_id)
                conflict_msg = (
                    f"Matched {len(matched_rules)} rules; selected '{selected.rule_id}' "
                    f"(priority={selected.priority}) over [{others}]."
                )
            else:
                conflict_msg = f"Single rule matched: '{selected.rule_id}' (priority={selected.priority})."

            if selected.recommended_action == RegistryRuleAction.ALLOW:
                self._allowlisted_hits += 1
                return RegistryEvaluationDecision(
                    matched=True,
                    rule_id=selected.rule_id,
                    title=selected.title,
                    recommended_action=RegistryRuleAction.ALLOW,
                    effective_action=RegistryRuleAction.ALLOW,
                    audit_would_block=False,
                    enforce_mode=self.enforce_mode,
                    severity="clean",
                    category="allow",
                    reason_code="explicit_allow_rule",
                    explanation=selected.rationale or selected.title,
                    conflict_explanation=conflict_msg,
                    matched_rule_ids=tuple(r.rule_id for r in matched_rules),
                    mitre_technique=selected.mitre_technique,
                    hive=resolved_hive.value,
                    key_path=key_path,
                    operation=op.value,
                    value_name=value_name,
                    reversible_backup=False,
                    policy_version=self.policy_version,
                    normalized_event_id=normalized_event_id,
                    process_identity_trusted=proc_trusted,
                )

            would_block = bool(
                selected.recommended_action == RegistryRuleAction.BLOCK or selected.block_eligible
            )
            if self.enforce_mode and selected.recommended_action == RegistryRuleAction.BLOCK and selected.block_eligible:
                effective = RegistryRuleAction.BLOCK
                self._enforced_blocks += 1
                audit_would_block = False
            else:
                effective = (
                    RegistryRuleAction.AUDIT
                    if selected.recommended_action == RegistryRuleAction.BLOCK
                    else selected.recommended_action
                )
                audit_would_block = would_block
                if audit_would_block:
                    self._would_block_hits += 1
            self._audit_hits += 1

            captured_snapshot_id = ""
            if selected.reversible_backup and op in (
                RegistryOperation.SET_VALUE,
                RegistryOperation.DELETE_VALUE,
                RegistryOperation.CREATE_KEY,
                RegistryOperation.DELETE_KEY,
                RegistryOperation.RENAME_KEY,
                RegistryOperation.SET_SECURITY,
                RegistryOperation.RESTORE_KEY,
            ):
                snap = self.capture_rollback_snapshot(
                    hive=resolved_hive.value,
                    key_path=key_path,
                    value_name=value_name,
                    operation=op.value,
                    prior_value_data=prior_value_data,
                    new_value_data=value_data,
                    rule_id=selected.rule_id,
                    value_type=value_type,
                    security_descriptor=security_descriptor,
                    new_key_path=new_key_path,
                )
                captured_snapshot_id = snap.snapshot_id

            return RegistryEvaluationDecision(
                matched=True,
                rule_id=selected.rule_id,
                title=selected.title,
                recommended_action=selected.recommended_action,
                effective_action=effective,
                audit_would_block=audit_would_block,
                enforce_mode=self.enforce_mode,
                severity=selected.severity,
                category=selected.category,
                reason_code=f"registry_{selected.rule_id.lower()}",
                explanation=(
                    f"{selected.title}: {op.value} on {key_path}"
                    + (f"\\{value_name}" if value_name else "")
                    + (" [audit-only mode]" if not self.enforce_mode else "")
                ),
                conflict_explanation=conflict_msg,
                matched_rule_ids=tuple(r.rule_id for r in matched_rules),
                mitre_technique=selected.mitre_technique,
                hive=resolved_hive.value,
                key_path=key_path,
                operation=op.value,
                value_name=value_name,
                reversible_backup=selected.reversible_backup,
                policy_version=self.policy_version,
                normalized_event_id=normalized_event_id,
                snapshot_id=captured_snapshot_id,
                process_identity_trusted=proc_trusted,
            )

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "policy_version": self.policy_version,
                "enforce_mode": self.enforce_mode,
                "rules_total": len(self._rules),
                "rules_enabled": sum(1 for r in self._rules if r.enabled),
                "events_evaluated": self._events_evaluated,
                "audit_hits": self._audit_hits,
                "would_block_hits": self._would_block_hits,
                "enforced_blocks": self._enforced_blocks,
                "allowlisted_hits": self._allowlisted_hits,
                "expired_rules_skipped": self._expired_rules_skipped,
                "rollback_snapshots_captured": len(self._snapshots),
            }


@dataclass(frozen=True)
class SimulatedRegistryCase:
    case_id: str
    key_path: str
    operation: str = "set_value"
    value_name: str = ""
    value_data: str = ""
    process_name: str = ""
    signer_status: str = "unknown"
    signer_name: str = ""
    hive: str = ""
    expected_matched: Optional[bool] = None
    description: str = ""


class RegistryEventSimulator:
    """Offline test & operator audit harness exercising RegistryPolicyEngine."""

    def __init__(self, policy_engine: Optional[RegistryPolicyEngine] = None) -> None:
        self.engine = policy_engine or RegistryPolicyEngine(enforce_mode=False)

    @staticmethod
    def standard_workload_cases() -> list[SimulatedRegistryCase]:
        return [
            SimulatedRegistryCase(
                case_id="benign_explorer_mru",
                key_path=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
                operation="set_value",
                value_name="0",
                value_data="report.pdf",
                process_name=r"C:\Windows\explorer.exe",
                expected_matched=False,
                description="Benign shell dialog MRU update",
            ),
            SimulatedRegistryCase(
                case_id="benign_open_key_run",
                key_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                operation="open_key",
                value_name="",
                value_data="",
                process_name=r"C:\Windows\System32\taskmgr.exe",
                expected_matched=False,
                description="Benign read-only key open by Task Manager",
            ),
            SimulatedRegistryCase(
                case_id="benign_trustedinstaller_service",
                key_path=r"HKLM\System\CurrentControlSet\Services\wuauserv",
                operation="set_value",
                value_name="ImagePath",
                value_data=r"C:\Windows\System32\svchost.exe -k netsvcs",
                process_name=r"C:\Windows\servicing\TrustedInstaller.exe",
                signer_status="signed_verified",
                signer_name="Microsoft Windows",
                expected_matched=False,
                description="Legitimate Windows Update service maintenance by verified TrustedInstaller",
            ),
            SimulatedRegistryCase(
                case_id="malicious_spoofed_svchost_temp",
                key_path=r"HKLM\System\CurrentControlSet\Services\EvilSvc",
                operation="set_value",
                value_name="ImagePath",
                value_data=r"C:\Temp\evil.exe",
                process_name=r"C:\Temp\svchost.exe",
                signer_status="unsigned",
                expected_matched=True,
                description="Masquerading unsigned svchost.exe in Temp must not bypass policy",
            ),
            SimulatedRegistryCase(
                case_id="malicious_unsigned_trustedinstaller",
                key_path=r"HKLM\System\CurrentControlSet\Services\SentinelService",
                operation="set_value",
                value_name="Start",
                value_data="4",
                process_name=r"C:\Windows\servicing\TrustedInstaller.exe",
                signer_status="unsigned",
                expected_matched=True,
                description="Unsigned TrustedInstaller must not bypass Sentinel self-defense",
            ),
            SimulatedRegistryCase(
                case_id="malicious_sentinel_tamper",
                key_path=r"HKLM\System\CurrentControlSet\Services\SentinelService",
                operation="set_value",
                value_name="Start",
                value_data="4",
                process_name=r"C:\Users\Public\disabler.exe",
                expected_matched=True,
                description="Unauthorized disabling of SentinelService start type",
            ),
            SimulatedRegistryCase(
                case_id="malicious_ifeo_hijack",
                key_path=r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
                operation="set_value",
                value_name="Debugger",
                value_data=r"C:\Windows\Temp\payload.exe",
                process_name=r"C:\Temp\dropper.exe",
                expected_matched=True,
                description="Sticky Keys IFEO Debugger hijack",
            ),
            SimulatedRegistryCase(
                case_id="malicious_run_powershell",
                key_path=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                operation="set_value",
                value_name="Updater",
                value_data="powershell -enc SQBFAFgA",
                process_name=r"C:\Users\Public\loader.exe",
                expected_matched=True,
                description="Encoded PowerShell persistence under HKCU Run",
            ),
        ]

    def simulate_batch(
        self, cases: Optional[Sequence[SimulatedRegistryCase]] = None
    ) -> dict[str, Any]:
        run_cases = list(cases) if cases is not None else self.standard_workload_cases()
        results: list[dict[str, Any]] = []
        mismatches = 0
        for case in run_cases:
            decision = self.engine.evaluate(
                key_path=case.key_path,
                operation=case.operation,
                value_name=case.value_name,
                value_data=case.value_data,
                process_name=case.process_name,
                signer_status=case.signer_status,
                signer_name=case.signer_name,
                hive=case.hive,
            )
            ok = True if case.expected_matched is None else (decision.matched == case.expected_matched)
            if not ok:
                mismatches += 1
            results.append(
                {
                    "case_id": case.case_id,
                    "description": case.description,
                    "passed_expectation": ok,
                    "decision": decision.to_dict(),
                }
            )
        return {
            "policy_version": self.engine.policy_version,
            "enforce_mode": self.engine.enforce_mode,
            "total_cases": len(results),
            "mismatches": mismatches,
            "results": results,
            "engine_stats": self.engine.stats(),
        }


__all__ = [
    "REGISTRY_OPERATION_CONTRACTS",
    "REGISTRY_POLICY_VERSION",
    "REGISTRY_PROTECTION_SCOPE",
    "RegistryEvaluationDecision",
    "RegistryEventSimulator",
    "RegistryHive",
    "RegistryOperation",
    "RegistryOperationContract",
    "RegistryPolicyEngine",
    "RegistryRollbackSnapshot",
    "RegistryRule",
    "RegistryRuleAction",
    "default_registry_rules",
    "get_registry_operation_contracts",
    "get_registry_threat_model",
    "normalize_registry_hive",
    "normalize_registry_key_path",
]
