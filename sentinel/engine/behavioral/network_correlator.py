"""Suspicious outbound network activity correlation detector."""

from __future__ import annotations

from collections import deque
import ipaddress
import threading
import time
from typing import Iterable, Optional

from sentinel.engine.behavioral.models import (
    BehaviorCategory,
    BehaviorSeverity,
    BehavioralAlert,
    NetworkEvent,
)
from sentinel.engine.behavioral.process_monitor import (
    ProcessBehaviorMonitor,
    _TEMP_DIR_MARKERS,
    _norm_proc_name,
)

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]
    PSUTIL_AVAILABLE = False

DEFAULT_SUSPICIOUS_PORTS = frozenset({4444, 5555, 6666, 6667, 1337, 31337})

_SCRIPT_AND_OFFICE_NETWORKERS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "regsvr32.exe",
        "rundll32.exe",
        "certutil.exe",
    }
)


def _is_external_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not (ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return False


class NetworkActivityCorrelator:
    """Correlates process identities/paths with outbound socket endpoints to surface C2 traits."""

    def __init__(
        self,
        *,
        suspicious_ports: Optional[Iterable[int]] = None,
        process_monitor: Optional[ProcessBehaviorMonitor] = None,
        beacon_threshold: int = 5,
        beacon_window_seconds: float = 30.0,
    ) -> None:
        self.suspicious_ports = set(DEFAULT_SUSPICIOUS_PORTS)
        if suspicious_ports is not None:
            self.suspicious_ports.update(int(p) for p in suspicious_ports)
        self.process_monitor = process_monitor
        self.beacon_threshold = max(3, int(beacon_threshold))
        self.beacon_window_seconds = max(5.0, float(beacon_window_seconds))

        self._lock = threading.RLock()
        self._seen_flows: set[tuple[Optional[int], str, int]] = set()
        self._beacon_history: dict[tuple[str, str, int], deque[float]] = {}

    def ingest_event(self, event: NetworkEvent) -> list[BehavioralAlert]:
        """Inspect an outbound connection event correlated with process context."""
        alerts: list[BehavioralAlert] = []
        if not event.remote_ip or not _is_external_ip(event.remote_ip):
            return alerts

        now_ts = event.timestamp if event.timestamp is not None else time.time()
        proc_name = event.process_name
        exe_path = event.exe_path
        if event.pid is not None and self.process_monitor is not None:
            proc_info = self.process_monitor.get_process(event.pid)
            if proc_info is not None:
                proc_name = proc_name or proc_info.name
                exe_path = exe_path or proc_info.exe_path

        norm_proc = _norm_proc_name(proc_name)
        endpoint = f"{event.remote_ip}:{event.remote_port}"

        # 1. Known high-risk / C2 / backdoor ports
        if event.remote_port in self.suspicious_ports:
            alerts.append(
                BehavioralAlert(
                    detector="network_correlator",
                    category=BehaviorCategory.NETWORK_C2,
                    severity=BehaviorSeverity.HIGH,
                    rule_id="NET_SUSPICIOUS_PORT",
                    title="Outbound connection to high-risk C2/backdoor port",
                    description=f"Process {proc_name or 'unknown'} connected to {endpoint}.",
                    pid=event.pid,
                    process_name=proc_name,
                    target=endpoint,
                    mitre_technique="T1571",
                    metadata={"exe_path": exe_path, "protocol": event.protocol},
                )
            )

        # 2. Outbound traffic from Office documents or LOLBins
        if norm_proc in _SCRIPT_AND_OFFICE_NETWORKERS:
            alerts.append(
                BehavioralAlert(
                    detector="network_correlator",
                    category=BehaviorCategory.NETWORK_C2,
                    severity=BehaviorSeverity.HIGH,
                    rule_id="NET_SCRIPT_OR_OFFICE_EGRESS",
                    title="Unexpected outbound network connection from Office/LOLBin process",
                    description=f"Process {proc_name} initiated connection to {endpoint}.",
                    pid=event.pid,
                    process_name=proc_name,
                    target=endpoint,
                    mitre_technique="T1071",
                    metadata={"exe_path": exe_path},
                )
            )

        # 3. Temp-directory binary networking + periodic beaconing correlation
        lower_exe = (exe_path or "").lower().replace("/", "\\")
        lower_exe_posix = (exe_path or "").lower().replace("\\", "/")
        is_temp_exe = any(m in lower_exe or m in lower_exe_posix for m in _TEMP_DIR_MARKERS)

        with self._lock:
            b_key = (norm_proc or exe_path, event.remote_ip, event.remote_port)
            q = self._beacon_history.setdefault(b_key, deque())
            q.append(now_ts)
            cutoff = now_ts - self.beacon_window_seconds
            while q and q[0] < cutoff:
                q.popleft()
            hit_count = len(q)

        if is_temp_exe and hit_count >= 1:
            alerts.append(
                BehavioralAlert(
                    detector="network_correlator",
                    category=BehaviorCategory.NETWORK_C2,
                    severity=BehaviorSeverity.HIGH if hit_count >= 2 else BehaviorSeverity.SUSPICIOUS,
                    rule_id="NET_TEMP_BINARY_BEACON",
                    title="Executable in temporary staging folder making external connection",
                    description=f"Binary at {exe_path} contacted {endpoint} ({hit_count}x).",
                    pid=event.pid,
                    process_name=proc_name,
                    target=endpoint,
                    mitre_technique="T1071.001",
                    metadata={"exe_path": exe_path, "hit_count": hit_count},
                )
            )
        elif hit_count == self.beacon_threshold:
            alerts.append(
                BehavioralAlert(
                    detector="network_correlator",
                    category=BehaviorCategory.NETWORK_C2,
                    severity=BehaviorSeverity.SUSPICIOUS,
                    rule_id="NET_REPEATED_BEACON",
                    title="Repeated external network beaconing cadence observed",
                    description=(
                        f"Process {proc_name or 'unknown'} connected to {endpoint} "
                        f"{hit_count} times within {self.beacon_window_seconds:.0f}s."
                    ),
                    pid=event.pid,
                    process_name=proc_name,
                    target=endpoint,
                    mitre_technique="T1071",
                    metadata={"hit_count": hit_count},
                )
            )

        return alerts

    def poll_live_connections(self) -> list[BehavioralAlert]:
        """Inspect live TCP/UDP connections via psutil and evaluate newly established flows."""
        if not PSUTIL_AVAILABLE or psutil is None:
            return []

        alerts: list[BehavioralAlert] = []
        current_flows: set[tuple[Optional[int], str, int]] = set()
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            return []

        for conn in conns:
            raddr = getattr(conn, "raddr", None)
            if not raddr:
                continue
            rip = getattr(raddr, "ip", None) or (raddr[0] if len(raddr) >= 1 else "")
            rport = int(getattr(raddr, "port", 0) or (raddr[1] if len(raddr) >= 2 else 0))
            if not rip or rport <= 0:
                continue
            pid = int(conn.pid) if conn.pid is not None else None
            flow_key = (pid, rip, rport)
            current_flows.add(flow_key)

            with self._lock:
                already_seen = flow_key in self._seen_flows
                if not already_seen:
                    self._seen_flows.add(flow_key)
            if already_seen:
                continue

            proc_name = ""
            exe_path = ""
            if pid is not None and self.process_monitor is not None:
                pinfo = self.process_monitor.get_process(pid)
                if pinfo is not None:
                    proc_name = pinfo.name
                    exe_path = pinfo.exe_path

            alerts.extend(
                self.ingest_event(
                    NetworkEvent(
                        pid=pid,
                        process_name=proc_name,
                        remote_ip=rip,
                        remote_port=rport,
                        exe_path=exe_path,
                    )
                )
            )

        with self._lock:
            self._seen_flows.intersection_update(current_flows)

        return alerts
