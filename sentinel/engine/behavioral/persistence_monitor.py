"""Registry modification and cross-platform persistence mechanism monitor."""

from __future__ import annotations

import re
import sys
import threading
from pathlib import Path
from typing import Optional

from sentinel.engine.behavioral.models import (
    BehaviorCategory,
    BehaviorSeverity,
    BehavioralAlert,
    FilePersistenceEvent,
    RegistryModificationEvent,
)

_AUTORUN_KEY_RE = re.compile(
    r"(?:\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\(?:run|runonce|runservices)|"
    r"\\software\\microsoft\\windows nt\\currentversion\\winlogon|"
    r"\\software\\microsoft\\windows nt\\currentversion\\image file execution options\\[^\\]+$|"
    r"\\software\\microsoft\\windows nt\\currentversion\\windows\\appinit_dlls|"
    r"\\system\\currentcontrolset\\services\\[^\\]+)",
    re.IGNORECASE,
)

_HIGH_RISK_REG_VALUE_RE = re.compile(
    r"(?:powershell|mshta|wscript|cscript|rundll32|regsvr32|cmd\.exe\s+/c|"
    r"\\temp\\|\\appdata\\local\\temp\\|/tmp/|https?://|debugger)",
    re.IGNORECASE,
)

_STARTUP_PATH_MARKERS = (
    "\\start menu\\programs\\startup\\",
    "/autostart/",
    "/etc/cron",
    "/var/spool/cron/",
    "/etc/systemd/system/",
    "/.config/systemd/user/",
    "/.bashrc",
    "/.profile",
)

_PERSISTENCE_EXTS = frozenset(
    {".lnk", ".bat", ".cmd", ".vbs", ".vbe", ".ps1", ".exe", ".dll", ".hta", ".desktop", ".service", ".sh"}
)


class PersistenceMonitor:
    """
    Detects Registry autorun/debugger/service tampering and filesystem persistence
    drops, plus read-only snapshot diffing for Windows Run keys & startup paths.
    """

    def __init__(self, watched_startup_dirs: Optional[list[Path]] = None) -> None:
        from sentinel.engine.integrations.registry_policy import RegistryPolicyEngine

        self._lock = threading.RLock()
        self._watched_startup_dirs = [Path(p) for p in (watched_startup_dirs or [])]
        self._startup_baseline: dict[str, set[str]] = {}
        self._reg_baseline: dict[str, dict[str, str]] = {}
        self._initialized_startup = False
        self._initialized_registry = False
        self.registry_engine = RegistryPolicyEngine(enforce_mode=False)

    def inspect_registry_event(self, event: RegistryModificationEvent) -> list[BehavioralAlert]:
        """Evaluate a Windows Registry modification event via RegistryPolicyEngine."""
        key_norm = event.key_path.replace("/", "\\").strip()
        val_data = event.value_data.strip()
        decision = self.registry_engine.evaluate(
            key_path=key_norm,
            operation=event.operation or "set_value",
            value_name=event.value_name,
            value_data=val_data,
            process_name=event.process_name,
        )
        if not decision.matched or decision.effective_action.value == "allow":
            return []

        sev_map = {
            "critical": BehaviorSeverity.CRITICAL,
            "high": BehaviorSeverity.HIGH,
            "suspicious": BehaviorSeverity.SUSPICIOUS,
            "info": BehaviorSeverity.INFO,
        }
        severity = sev_map.get(decision.severity.lower(), BehaviorSeverity.SUSPICIOUS)
        category = (
            BehaviorCategory.REGISTRY_TAMPER
            if decision.category == "registry_tamper"
            else BehaviorCategory.PERSISTENCE
        )
        # Preserve canonical behavioral alert rule IDs expected by callers
        rule_id = decision.rule_id
        if rule_id == "REG_AUTORUN_HIGH_RISK_PAYLOAD":
            rule_id = "REG_AUTORUN_PERSISTENCE"
            severity = BehaviorSeverity.HIGH
        elif rule_id == "REG_WINLOGON_SHELL_USERINIT":
            rule_id = "REG_WINLOGON_HIJACK"

        target = f"{key_norm}\\{event.value_name}" if event.value_name and rule_id == "REG_AUTORUN_PERSISTENCE" else key_norm
        return [
            BehavioralAlert(
                detector="persistence_monitor",
                category=category,
                severity=severity,
                rule_id=rule_id,
                title=decision.title,
                description=decision.explanation,
                pid=event.pid,
                process_name=event.process_name,
                target=target,
                mitre_technique=decision.mitre_technique,
                metadata={
                    "key_path": key_norm,
                    "value_name": event.value_name,
                    "value_data": val_data[:512],
                    "effective_action": decision.effective_action.value,
                    "audit_would_block": decision.audit_would_block,
                    "conflict_explanation": decision.conflict_explanation,
                },
            )
        ]

    def inspect_persistence_event(self, event: FilePersistenceEvent) -> list[BehavioralAlert]:
        """Evaluate filesystem persistence additions (Startup folder, cron, systemd, autostart)."""
        norm = event.path.replace("\\", "/").lower()
        p = Path(event.path)
        matches_location = any(m.replace("\\", "/") in norm for m in _STARTUP_PATH_MARKERS)
        if not matches_location:
            for root in self._watched_startup_dirs:
                try:
                    p.resolve(strict=False).relative_to(root.resolve(strict=False))
                    matches_location = True
                    break
                except ValueError:
                    continue

        if not matches_location:
            return []

        ext = p.suffix.lower()
        if ext and ext not in _PERSISTENCE_EXTS and not norm.endswith((".bashrc", ".profile")):
            return []

        return [
            BehavioralAlert(
                detector="persistence_monitor",
                category=BehaviorCategory.PERSISTENCE,
                severity=BehaviorSeverity.SUSPICIOUS,
                rule_id="FILE_STARTUP_PERSISTENCE",
                title="Persistence artifact created or modified in startup location",
                description=f"Startup/autostart path {event.operation}: {event.path}",
                pid=event.pid,
                process_name=event.process_name,
                target=event.path,
                mitre_technique="T1547.001",
                metadata={"operation": event.operation},
            )
        ]

    def poll_startup_directories(self) -> list[BehavioralAlert]:
        """Poll configured startup directories for newly added persistence artifacts."""
        alerts: list[BehavioralAlert] = []
        with self._lock:
            first_pass = not self._initialized_startup
            self._initialized_startup = True
            for d in self._watched_startup_dirs:
                if not d.is_dir():
                    continue
                try:
                    current = {child.name: str(child) for child in d.iterdir() if child.is_file()}
                except OSError:
                    continue
                prev = self._startup_baseline.get(str(d))
                self._startup_baseline[str(d)] = set(current.keys())
                if first_pass or prev is None:
                    continue
                for added in sorted(set(current.keys()) - prev):
                    alerts.extend(
                        self.inspect_persistence_event(
                            FilePersistenceEvent(path=current[added], operation="created")
                        )
                    )
        return alerts

    def poll_windows_registry_autoruns(self) -> list[BehavioralAlert]:
        """Read-only diff snapshot of standard HKCU/HKLM Run keys on Windows hosts."""
        if sys.platform != "win32":
            return []
        try:
            import winreg  # type: ignore[import-not-found]
        except ImportError:
            return []

        targets = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ]
        alerts: list[BehavioralAlert] = []
        with self._lock:
            first_pass = not self._initialized_registry
            self._initialized_registry = True
            for hive, subkey in targets:
                hive_label = "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM"
                full_key = f"{hive_label}\\{subkey}"
                current: dict[str, str] = {}
                try:
                    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                        idx = 0
                        while True:
                            try:
                                vname, vval, _vtype = winreg.EnumValue(k, idx)
                                current[str(vname)] = str(vval)
                                idx += 1
                            except OSError:
                                break
                except OSError:
                    continue
                prev = self._reg_baseline.get(full_key)
                self._reg_baseline[full_key] = current
                if first_pass or prev is None:
                    continue
                for vname, vval in current.items():
                    if vname not in prev or prev[vname] != vval:
                        alerts.extend(
                            self.inspect_registry_event(
                                RegistryModificationEvent(
                                    key_path=full_key,
                                    value_name=vname,
                                    value_data=vval,
                                    operation="set_value",
                                )
                            )
                        )
        return alerts
