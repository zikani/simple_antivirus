"""Sliding-window ransomware behavior and canary tripwire detector."""

from __future__ import annotations

from collections import deque
from pathlib import Path
import threading
import time
from typing import Iterable, Optional

from sentinel.engine.behavioral.models import (
    BehaviorCategory,
    BehaviorSeverity,
    BehavioralAlert,
    FileActivityEvent,
)

_RANSOM_EXTENSIONS = frozenset(
    {
        ".locked",
        ".encrypted",
        ".enc",
        ".cry",
        ".crypt",
        ".crypted",
        ".locky",
        ".lockbit",
        ".ryuk",
        ".akira",
        ".blackcat",
        ".ransom",
    }
)

_RANSOM_NOTE_TOKENS = (
    "decrypt_instructions",
    "how_to_decrypt",
    "how_to_recover",
    "readme_decrypt",
    "restore_my_files",
    "your_files_encrypted",
)


class RansomwareBehaviorDetector:
    """
    Correlates filesystem burst rates, extension transformations, high-entropy writes,
    ransom notes, and canary decoy modifications inside a sliding time window.
    """

    def __init__(
        self,
        *,
        window_seconds: float = 10.0,
        mass_modify_threshold: int = 15,
        entropy_burst_threshold: int = 8,
        high_entropy_cutoff: float = 7.2,
        alert_cooldown_seconds: float = 15.0,
        canary_paths: Optional[Iterable[Path | str]] = None,
    ) -> None:
        self.window_seconds = max(1.0, float(window_seconds))
        self.mass_modify_threshold = max(5, int(mass_modify_threshold))
        self.entropy_burst_threshold = max(4, int(entropy_burst_threshold))
        self.high_entropy_cutoff = float(high_entropy_cutoff)
        self.alert_cooldown_seconds = max(1.0, float(alert_cooldown_seconds))

        self._lock = threading.RLock()
        self._events: deque[tuple[float, FileActivityEvent]] = deque()
        self._last_rule_alert: dict[str, float] = {}
        self._canaries: set[str] = {
            str(Path(p)).lower().replace("\\", "/") for p in (canary_paths or [])
        }

    def register_canary(self, path: Path | str) -> None:
        with self._lock:
            self._canaries.add(str(Path(path)).lower().replace("\\", "/"))

    @property
    def canary_count(self) -> int:
        with self._lock:
            return len(self._canaries)

    def _should_emit(self, rule_key: str, now_ts: float) -> bool:
        last = self._last_rule_alert.get(rule_key)
        if last is not None and (now_ts - last) < self.alert_cooldown_seconds:
            return False
        self._last_rule_alert[rule_key] = now_ts
        return True

    def record_activity(self, event: FileActivityEvent) -> list[BehavioralAlert]:
        """Record a filesystem event and return any triggered ransomware alerts."""
        now_ts = event.timestamp if event.timestamp is not None else time.monotonic()
        alerts: list[BehavioralAlert] = []
        norm_path = event.path.lower().replace("\\", "/")
        actor_key = f"{event.pid or 'global'}:{event.process_name or 'unknown'}"

        with self._lock:
            # 1. Canary / decoy tripwire immediate detection
            if norm_path in self._canaries and event.operation in ("modified", "renamed", "deleted"):
                alerts.append(
                    BehavioralAlert(
                        detector="ransomware_detector",
                        category=BehaviorCategory.RANSOMWARE,
                        severity=BehaviorSeverity.CRITICAL,
                        rule_id="RANSOM_CANARY_TRIPWIRE",
                        title="Decoy canary file tampered with or encrypted",
                        description=f"Protected canary file {event.path} underwent {event.operation}.",
                        pid=event.pid,
                        process_name=event.process_name,
                        target=event.path,
                        mitre_technique="T1486",
                        metadata={"operation": event.operation, "dest_path": event.dest_path},
                    )
                )

            # 2. Ransom note artifact filename drop
            fname_low = Path(event.path).name.lower()
            if event.operation in ("created", "modified") and any(
                tok in fname_low for tok in _RANSOM_NOTE_TOKENS
            ):
                if self._should_emit(f"note:{fname_low}", now_ts):
                    alerts.append(
                        BehavioralAlert(
                            detector="ransomware_detector",
                            category=BehaviorCategory.RANSOMWARE,
                            severity=BehaviorSeverity.HIGH,
                            rule_id="RANSOM_NOTE_CREATED",
                            title="Likely ransomware instruction note written to disk",
                            description=f"Created ransom-note artifact {event.path}.",
                            pid=event.pid,
                            process_name=event.process_name,
                            target=event.path,
                            mitre_technique="T1486",
                        )
                    )

            # Prune expired events outside sliding window
            self._events.append((now_ts, event))
            cutoff = now_ts - self.window_seconds
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()

            # Aggregate per-actor stats within window
            actor_events = [
                ev
                for _t, ev in self._events
                if (ev.pid == event.pid if event.pid is not None else True)
            ]
            distinct_targets = {ev.path.lower() for ev in actor_events}
            high_entropy_targets = {
                ev.path.lower()
                for ev in actor_events
                if ev.entropy is not None and ev.entropy >= self.high_entropy_cutoff
            }
            ransom_ext_renames = [
                ev
                for ev in actor_events
                if ev.operation == "renamed"
                and ev.dest_path
                and Path(ev.dest_path).suffix.lower() in _RANSOM_EXTENSIONS
            ]

            if len(ransom_ext_renames) >= max(4, self.entropy_burst_threshold // 2):
                if self._should_emit(f"ext_rename:{actor_key}", now_ts):
                    alerts.append(
                        BehavioralAlert(
                            detector="ransomware_detector",
                            category=BehaviorCategory.RANSOMWARE,
                            severity=BehaviorSeverity.CRITICAL,
                            rule_id="RANSOM_EXTENSION_MUTATION_BURST",
                            title="Rapid ransomware extension renaming burst detected",
                            description=(
                                f"Observed {len(ransom_ext_renames)} file renames into known ransomware "
                                f"extensions within {self.window_seconds:.0f}s."
                            ),
                            pid=event.pid,
                            process_name=event.process_name,
                            target=event.dest_path or event.path,
                            mitre_technique="T1486",
                            metadata={"rename_count": len(ransom_ext_renames)},
                        )
                    )

            if len(high_entropy_targets) >= self.entropy_burst_threshold:
                if self._should_emit(f"entropy_burst:{actor_key}", now_ts):
                    alerts.append(
                        BehavioralAlert(
                            detector="ransomware_detector",
                            category=BehaviorCategory.RANSOMWARE,
                            severity=BehaviorSeverity.CRITICAL,
                            rule_id="RANSOM_HIGH_ENTROPY_WRITE_BURST",
                            title="Mass high-entropy file encryption burst detected",
                            description=(
                                f"Observed {len(high_entropy_targets)} high-entropy (>= {self.high_entropy_cutoff}) "
                                f"file modifications within {self.window_seconds:.0f}s."
                            ),
                            pid=event.pid,
                            process_name=event.process_name,
                            target=event.path,
                            mitre_technique="T1486",
                            metadata={"high_entropy_files": len(high_entropy_targets)},
                        )
                    )
            elif len(distinct_targets) >= self.mass_modify_threshold:
                if self._should_emit(f"mass_modify:{actor_key}", now_ts):
                    alerts.append(
                        BehavioralAlert(
                            detector="ransomware_detector",
                            category=BehaviorCategory.RANSOMWARE,
                            severity=BehaviorSeverity.HIGH,
                            rule_id="RANSOM_MASS_FILESYSTEM_MUTATION",
                            title="Rapid bulk filesystem modification spike detected",
                            description=(
                                f"Observed operations on {len(distinct_targets)} distinct files "
                                f"within {self.window_seconds:.0f}s."
                            ),
                            pid=event.pid,
                            process_name=event.process_name,
                            target=event.path,
                            mitre_technique="T1486",
                            metadata={"distinct_files": len(distinct_targets)},
                        )
                    )

        return alerts
