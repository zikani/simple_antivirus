"""Process creation and parent-child lineage behavioral monitor."""

from __future__ import annotations

import re
import threading
import time
from pathlib import PureWindowsPath
from typing import Optional

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]
    PSUTIL_AVAILABLE = False

from sentinel.engine.behavioral.models import (
    BehaviorCategory,
    BehaviorSeverity,
    BehavioralAlert,
    ProcessEvent,
)

# Parent apps that should rarely spawn command interpreters / script engines
_SUSPICIOUS_PARENTS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "msaccess.exe",
        "acrord32.exe",
        "acrobat.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "w3wp.exe",
    }
)

_SHELL_OR_LOLBIN_CHILDREN = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "pwsh",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "wmic.exe",
        "bash",
        "sh",
        "dash",
    }
)

_TEMP_DIR_MARKERS = (
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "/tmp/",  # nosec B108 - read-only detection pattern matching suspicious process paths
    "/var/tmp/",  # nosec B108 - read-only detection pattern matching suspicious process paths
    "/dev/shm/",  # nosec B108 - read-only detection pattern matching suspicious process paths
    "\\windows\\tasks\\",
    "\\users\\public\\",
)

_RECOVERY_INHIBITION_RE = re.compile(
    r"(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|"
    r"wbadmin\s+delete\s+catalog|bcdedit(?:\.exe)?\s+/set\s+\{?default\}?\s+recoveryenabled\s+no)",
    re.IGNORECASE,
)

_ENCODED_DOWNLOAD_RE = re.compile(
    r"(?:-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}|"
    r"(?:downloadstring|downloadfile|invoke-webrequest|frombase64string|certutil.*-urlcache|"
    r"curl\s+[^\r\n|]+\|\s*(?:ba)?sh))",
    re.IGNORECASE,
)


def _norm_proc_name(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return base.strip().lower()


class ProcessBehaviorMonitor:
    """Tracks active processes, detects suspicious parent-child spawns, and flags malicious commands."""

    def __init__(self, *, max_tracked: int = 4096) -> None:
        self._lock = threading.RLock()
        self._processes: dict[int, ProcessEvent] = {}
        self._seen_pids: set[int] = set()
        self._max_tracked = max(128, int(max_tracked))

    @property
    def tracked_count(self) -> int:
        with self._lock:
            return len(self._processes)

    def get_process(self, pid: int) -> Optional[ProcessEvent]:
        with self._lock:
            return self._processes.get(pid)

    def ingest_event(self, event: ProcessEvent) -> list[BehavioralAlert]:
        """Inspect a process creation or update event against lineage & execution rules."""
        alerts: list[BehavioralAlert] = []
        child_norm = _norm_proc_name(event.name)
        now_ts = event.timestamp if event.timestamp is not None else time.time()

        with self._lock:
            parent_ev = self._processes.get(event.ppid)
            parent_norm = _norm_proc_name(
                event.parent_name or (parent_ev.name if parent_ev else "")
            )
            if len(self._processes) >= self._max_tracked:
                # Evict oldest quarter deterministically
                for old_pid in list(self._processes.keys())[: self._max_tracked // 4]:
                    self._processes.pop(old_pid, None)
            self._processes[event.pid] = ProcessEvent(
                pid=event.pid,
                ppid=event.ppid,
                name=event.name,
                exe_path=event.exe_path,
                cmdline=event.cmdline,
                parent_name=event.parent_name or (parent_ev.name if parent_ev else ""),
                username=event.username,
                timestamp=now_ts,
            )

        # 1. Suspicious parent -> script/shell child relationship (e.g., winword.exe -> powershell.exe)
        if parent_norm in _SUSPICIOUS_PARENTS and child_norm in _SHELL_OR_LOLBIN_CHILDREN:
            alerts.append(
                BehavioralAlert(
                    detector="process_monitor",
                    category=BehaviorCategory.PROCESS_LINEAGE,
                    severity=BehaviorSeverity.HIGH,
                    rule_id="PROC_SUSPICIOUS_PARENT_SHELL",
                    title="Office/Browser spawned script or shell interpreter",
                    description=(
                        f"Parent process {parent_norm} (pid={event.ppid}) spawned "
                        f"{event.name} (pid={event.pid})."
                    ),
                    pid=event.pid,
                    process_name=event.name,
                    target=event.exe_path or event.cmdline[:240],
                    mitre_technique="T1059",
                    metadata={
                        "parent_name": parent_norm,
                        "ppid": event.ppid,
                        "cmdline": event.cmdline[:512],
                    },
                )
            )

        # 2. Ransomware recovery / shadow copy inhibition command
        if event.cmdline and _RECOVERY_INHIBITION_RE.search(event.cmdline):
            alerts.append(
                BehavioralAlert(
                    detector="process_monitor",
                    category=BehaviorCategory.RANSOMWARE,
                    severity=BehaviorSeverity.CRITICAL,
                    rule_id="PROC_SHADOW_COPY_INHIBITION",
                    title="Volume shadow copy or boot recovery inhibition detected",
                    description=(
                        f"Process {event.name} (pid={event.pid}) invoked recovery inhibition command."
                    ),
                    pid=event.pid,
                    process_name=event.name,
                    target=event.cmdline[:240],
                    mitre_technique="T1490",
                    metadata={"cmdline": event.cmdline[:512]},
                )
            )

        # 3. Encoded stager or remote download execution in CLI
        if event.cmdline and _ENCODED_DOWNLOAD_RE.search(event.cmdline):
            alerts.append(
                BehavioralAlert(
                    detector="process_monitor",
                    category=BehaviorCategory.PROCESS_EXECUTION,
                    severity=BehaviorSeverity.HIGH,
                    rule_id="PROC_ENCODED_OR_DOWNLOAD_STAGER",
                    title="Obfuscated or download-cradle command execution",
                    description=(
                        f"Process {event.name} (pid={event.pid}) executed encoded or download stager."
                    ),
                    pid=event.pid,
                    process_name=event.name,
                    target=event.cmdline[:240],
                    mitre_technique="T1059.001",
                    metadata={"cmdline": event.cmdline[:512]},
                )
            )

        # 4. Execution directly out of temporary / world-writable directories
        lower_exe = (event.exe_path or "").lower().replace("/", "\\")
        lower_exe_posix = (event.exe_path or "").lower().replace("\\", "/")
        if any(m in lower_exe or m in lower_exe_posix for m in _TEMP_DIR_MARKERS):
            exe_base = PureWindowsPath(event.exe_path).name.lower() if event.exe_path else child_norm
            if not exe_base.startswith(("setup", "install", "update")):
                alerts.append(
                    BehavioralAlert(
                        detector="process_monitor",
                        category=BehaviorCategory.PROCESS_EXECUTION,
                        severity=BehaviorSeverity.SUSPICIOUS,
                        rule_id="PROC_TEMP_DIR_EXECUTION",
                        title="Executable launched from temporary or public staging path",
                        description=f"Process {event.name} (pid={event.pid}) running from {event.exe_path}.",
                        pid=event.pid,
                        process_name=event.name,
                        target=event.exe_path,
                        mitre_technique="T1204",
                        metadata={"exe_path": event.exe_path, "ppid": event.ppid},
                    )
                )

        return alerts

    def poll_live_processes(self) -> list[BehavioralAlert]:
        """Collect current live OS processes via psutil and evaluate newly observed PIDs."""
        if not PSUTIL_AVAILABLE or psutil is None:
            return []

        snapshot: list[ProcessEvent] = []
        pid_names: dict[int, str] = {}
        try:
            procs = list(
                psutil.process_iter(attrs=["pid", "ppid", "name", "exe", "cmdline", "username"])
            )
            for p in procs:
                info = getattr(p, "info", {}) or {}
                pid = info.get("pid")
                if pid is not None and info.get("name"):
                    pid_names[int(pid)] = str(info["name"])

            for p in procs:
                info = getattr(p, "info", {}) or {}
                pid = info.get("pid")
                if pid is None:
                    continue
                pid_i = int(pid)
                ppid_i = int(info.get("ppid") or 0)
                name = str(info.get("name") or "")
                exe = str(info.get("exe") or "")
                cmd_raw = info.get("cmdline") or []
                cmdline = " ".join(str(x) for x in cmd_raw)[:1024] if isinstance(cmd_raw, (list, tuple)) else str(cmd_raw)[:1024]
                user = str(info.get("username") or "")
                snapshot.append(
                    ProcessEvent(
                        pid=pid_i,
                        ppid=ppid_i,
                        name=name,
                        exe_path=exe,
                        cmdline=cmdline,
                        parent_name=pid_names.get(ppid_i, ""),
                        username=user,
                    )
                )
        except Exception:
            return []

        alerts: list[BehavioralAlert] = []
        live_pids = {ev.pid for ev in snapshot}
        for ev in snapshot:
            is_new = False
            with self._lock:
                if ev.pid not in self._seen_pids:
                    self._seen_pids.add(ev.pid)
                    is_new = True
                elif ev.pid not in self._processes:
                    is_new = True
            if is_new:
                alerts.extend(self.ingest_event(ev))

        with self._lock:
            self._seen_pids.intersection_update(live_pids)
            for stale in [k for k in self._processes if k not in live_pids]:
                self._processes.pop(stale, None)

        return alerts
