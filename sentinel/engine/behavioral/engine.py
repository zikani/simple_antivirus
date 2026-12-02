"""Unified runtime behavioral monitoring engine coordinating process, persistence, ransomware, and network detectors."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from pathlib import Path
import threading
from typing import Callable, Iterable, Optional

from sentinel.engine.behavioral.models import (
    BehaviorSeverity,
    BehavioralAlert,
    BehavioralSnapshotSummary,
    FileActivityEvent,
    FilePersistenceEvent,
    NetworkEvent,
    ProcessEvent,
    RegistryModificationEvent,
)
from sentinel.engine.behavioral.network_correlator import NetworkActivityCorrelator
from sentinel.engine.behavioral.persistence_monitor import PersistenceMonitor
from sentinel.engine.behavioral.process_monitor import ProcessBehaviorMonitor
from sentinel.engine.behavioral.ransomware_detector import RansomwareBehaviorDetector

AlertCallback = Callable[[BehavioralAlert], None]


class BehavioralMonitorEngine:
    """
    Coordinates Sentinel's genuine runtime behavioral detectors across live polling
    and real-time filesystem/system event streams without any PyQt6 dependency.
    """

    def __init__(
        self,
        *,
        suspicious_ports: Optional[Iterable[int]] = None,
        watched_startup_dirs: Optional[list[Path]] = None,
        canary_paths: Optional[Iterable[Path | str]] = None,
        max_alert_history: int = 500,
        poll_interval_seconds: float = 3.0,
        on_alert: Optional[AlertCallback] = None,
    ) -> None:
        self.process_monitor = ProcessBehaviorMonitor()
        self.persistence_monitor = PersistenceMonitor(watched_startup_dirs=watched_startup_dirs)
        self.ransomware_detector = RansomwareBehaviorDetector(canary_paths=canary_paths)
        self.network_correlator = NetworkActivityCorrelator(
            suspicious_ports=suspicious_ports,
            process_monitor=self.process_monitor,
        )

        self._lock = threading.RLock()
        self._alerts: deque[BehavioralAlert] = deque(maxlen=max(50, int(max_alert_history)))
        self._poll_interval = max(0.5, float(poll_interval_seconds))
        self._on_alert = on_alert
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._poll_cycles = 0
        self._last_poll_at: Optional[str] = None
        self._last_error: Optional[str] = None

    def _emit_alerts(self, new_alerts: list[BehavioralAlert]) -> list[BehavioralAlert]:
        if not new_alerts:
            return []
        with self._lock:
            for alert in new_alerts:
                self._alerts.append(alert)
        if self._on_alert is not None:
            for alert in new_alerts:
                try:
                    self._on_alert(alert)
                except Exception:
                    pass
        return new_alerts

    def ingest_process_event(self, event: ProcessEvent) -> list[BehavioralAlert]:
        return self._emit_alerts(self.process_monitor.ingest_event(event))

    def ingest_registry_event(self, event: RegistryModificationEvent) -> list[BehavioralAlert]:
        return self._emit_alerts(self.persistence_monitor.inspect_registry_event(event))

    def ingest_persistence_event(self, event: FilePersistenceEvent) -> list[BehavioralAlert]:
        return self._emit_alerts(self.persistence_monitor.inspect_persistence_event(event))

    def record_file_activity(self, event: FileActivityEvent) -> list[BehavioralAlert]:
        emitted: list[BehavioralAlert] = []
        emitted.extend(self.ransomware_detector.record_activity(event))
        if event.operation in ("created", "modified"):
            emitted.extend(
                self.persistence_monitor.inspect_persistence_event(
                    FilePersistenceEvent(
                        path=event.path,
                        operation=event.operation,
                        pid=event.pid,
                        process_name=event.process_name,
                        timestamp=event.timestamp,
                    )
                )
            )
        return self._emit_alerts(emitted)

    def ingest_network_event(self, event: NetworkEvent) -> list[BehavioralAlert]:
        return self._emit_alerts(self.network_correlator.ingest_event(event))

    def run_poll_cycle(self) -> list[BehavioralAlert]:
        """Run one synchronous live telemetry sweep across processes, connections, and startup paths."""
        collected: list[BehavioralAlert] = []
        try:
            collected.extend(self.process_monitor.poll_live_processes())
            collected.extend(self.network_correlator.poll_live_connections())
            collected.extend(self.persistence_monitor.poll_startup_directories())
            collected.extend(self.persistence_monitor.poll_windows_registry_autoruns())
            with self._lock:
                self._poll_cycles += 1
                self._last_poll_at = datetime.now(timezone.utc).isoformat()
                self._last_error = None
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
        return self._emit_alerts(collected)

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="sentinel-behavioral-monitor",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._lock:
            self._thread = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            self.run_poll_cycle()
            if self._stop_event.wait(self._poll_interval):
                break

    def get_alerts(self, *, limit: int = 100) -> list[BehavioralAlert]:
        with self._lock:
            items = list(self._alerts)
        return items[-max(1, limit) :]

    def clear_alerts(self) -> int:
        with self._lock:
            count = len(self._alerts)
            self._alerts.clear()
            return count

    def summary(self) -> BehavioralSnapshotSummary:
        with self._lock:
            alerts = list(self._alerts)
            active = bool(self._thread is not None and self._thread.is_alive())
            return BehavioralSnapshotSummary(
                monitoring_active=active,
                total_alerts=len(alerts),
                critical_alerts=sum(1 for a in alerts if a.severity == BehaviorSeverity.CRITICAL),
                high_alerts=sum(1 for a in alerts if a.severity == BehaviorSeverity.HIGH),
                suspicious_alerts=sum(1 for a in alerts if a.severity == BehaviorSeverity.SUSPICIOUS),
                tracked_processes=self.process_monitor.tracked_count,
                canary_count=self.ransomware_detector.canary_count,
                poll_cycles=self._poll_cycles,
                last_poll_at=self._last_poll_at,
                last_error=self._last_error,
            )
