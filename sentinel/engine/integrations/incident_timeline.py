"""Bounded queryable IncidentTimeline and StagedResponseCoordinator.

Unifies VerdictPolicy, TOCTOU identity checks, strong-evidence gating,
idempotency/rate limiting, and audit-first staged escalation:
    observe -> alert -> recommend -> contain/quarantine -> block

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.models import EvidenceStrength, FileOutcome, FileScanResult, Verdict
from sentinel.engine.verdict import VerdictPolicy


class ResponseStage(str, Enum):
    OBSERVE = "observe"
    ALERT = "alert"
    RECOMMEND = "recommend"
    CONTAIN_QUARANTINE = "contain_quarantine"
    BLOCK = "block"


@dataclass(frozen=True)
class StagedResponseDecision:
    decision_id: str
    event_id: str
    stage: ResponseStage
    verdict: str
    policy_version: str
    reason_code: str
    reason: str
    confidence: str
    action_executed: bool
    enforce_mode: bool
    identity_revalidated: bool
    strong_evidence_present: bool
    target: str
    process_generation: Optional[tuple[int, int]] = None
    remediation_entry_id: Optional[str] = None
    rollback_available: bool = False
    deduplicated: bool = False
    timestamp_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["stage"] = self.stage.value
        d["process_generation"] = list(self.process_generation) if self.process_generation else None
        return d


@dataclass(frozen=True)
class IncidentRecord:
    sequence: int
    event_id: str
    timestamp_utc: str
    event_type: str
    severity: str
    verdict: str
    stage: str
    target: str
    process_pid: Optional[int]
    process_create_time_100ns: Optional[int]
    process_image: str
    reason_code: str
    explanation: str
    policy_version: str
    remediation_id: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class IncidentTimeline:
    """Thread-safe bounded incident timeline storing structured correlated events."""

    def __init__(self, *, max_entries: int = 1024) -> None:
        self._lock = threading.RLock()
        self._entries: deque[IncidentRecord] = deque(maxlen=max(32, int(max_entries)))
        self._seq = 0
        self._by_stage: dict[str, int] = {}
        self._by_severity: dict[str, int] = {}
        self._by_event_type: dict[str, int] = {}

    def append(
        self,
        *,
        event_id: str,
        event_type: str,
        severity: str,
        verdict: str,
        stage: str,
        target: str,
        process_pid: Optional[int] = None,
        process_create_time_100ns: Optional[int] = None,
        process_image: str = "unknown",
        reason_code: str = "",
        explanation: str = "",
        policy_version: str = "",
        remediation_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> IncidentRecord:
        with self._lock:
            self._seq += 1
            rec = IncidentRecord(
                sequence=self._seq,
                event_id=event_id or f"inc-{self._seq}",
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                event_type=event_type,
                severity=severity,
                verdict=verdict,
                stage=stage,
                target=target,
                process_pid=process_pid,
                process_create_time_100ns=process_create_time_100ns,
                process_image=process_image or "unknown",
                reason_code=reason_code,
                explanation=explanation,
                policy_version=policy_version,
                remediation_id=remediation_id,
                metadata=dict(metadata or {}),
            )
            self._entries.append(rec)
            self._by_stage[stage] = self._by_stage.get(stage, 0) + 1
            self._by_severity[severity] = self._by_severity.get(severity, 0) + 1
            self._by_event_type[event_type] = self._by_event_type.get(event_type, 0) + 1
            return rec

    def query(
        self,
        *,
        limit: int = 100,
        severity: Optional[str] = None,
        stage: Optional[str] = None,
        event_type: Optional[str] = None,
    ) -> list[IncidentRecord]:
        with self._lock:
            items = list(self._entries)
        if severity:
            items = [i for i in items if i.severity == severity]
        if stage:
            items = [i for i in items if i.stage == stage]
        if event_type:
            items = [i for i in items if i.event_type == event_type]
        return items[-max(1, int(limit)) :][::-1]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_recorded": self._seq,
                "retained_entries": len(self._entries),
                "by_stage": dict(self._by_stage),
                "by_severity": dict(self._by_severity),
                "by_event_type": dict(self._by_event_type),
            }

    def export(self, *, limit: int = 100) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "events": [e.to_dict() for e in self.query(limit=limit)],
        }


class UnifiedResponseCoordinator:
    """Staged response gate uniting VerdictPolicy, TOCTOU identity, and IncidentTimeline.

    Enforces:
    - Weak/contextual signals never authorize containment, quarantine, or blocking.
    - Incomplete / unverified / inconsistent identities fail closed before destructive action.
    - Rate limiting / idempotent deduplication prevents repeated action thrashing.
    - Default mode records audit/recommendations without mutating files unless auto_quarantine=True
      and strong/definitive evidence passes VerdictPolicy.
    """

    def __init__(
        self,
        *,
        timeline: Optional[IncidentTimeline] = None,
        remediation_coordinator: Any = None,
        enforce_mode: bool = False,
        auto_quarantine_malicious: bool = False,
        rate_limit_window_seconds: float = 2.0,
    ) -> None:
        self.timeline = timeline or IncidentTimeline()
        self.remediation = remediation_coordinator
        self.enforce_mode = bool(enforce_mode)
        self.auto_quarantine_malicious = bool(auto_quarantine_malicious)
        self.rate_limit_window_seconds = max(0.0, float(rate_limit_window_seconds))
        self._lock = threading.Lock()
        self._recent_actions: dict[str, float] = {}

    def _is_rate_limited(self, dedupe_key: str) -> bool:
        if self.rate_limit_window_seconds <= 0.0:
            return False
        now = time.monotonic()
        with self._lock:
            if len(self._recent_actions) >= 2048:
                self._recent_actions.clear()
            prev = self._recent_actions.get(dedupe_key)
            self._recent_actions[dedupe_key] = now
            if prev is not None and (now - prev) < self.rate_limit_window_seconds:
                return True
        return False

    def handle_file_verdict(
        self,
        scan_result: FileScanResult,
        *,
        event_id: str = "",
        process_generation: Optional[tuple[int, int]] = None,
        process_image: str = "unknown",
        identity_revalidated: bool = True,
    ) -> StagedResponseDecision:
        target = str(scan_result.path)
        ev_id = event_id or f"file-{uuid.uuid4().hex[:12]}"
        has_strong = any(
            ev.strength in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG)
            and ev.category != "test_artifact"
            for ev in scan_result.evidence
        )
        dedupe_key = f"file:{target}:{scan_result.verdict.value}"
        deduplicated = self._is_rate_limited(dedupe_key)

        stage = ResponseStage.OBSERVE
        action_executed = False
        rem_id: Optional[str] = None
        rollback_avail = False
        reason_code = "clean"
        reason = scan_result.reason or "File verified clean"

        if scan_result.verdict == Verdict.TEST_ARTIFACT:
            stage = ResponseStage.ALERT
            reason_code = "test_artifact_eicar"
        elif scan_result.verdict == Verdict.SUSPICIOUS:
            stage = ResponseStage.RECOMMEND if scan_result.file_identity_verified else ResponseStage.ALERT
            reason_code = "suspicious_evidence_review"
        elif scan_result.verdict == Verdict.MALICIOUS:
            allowed, gate_reason = VerdictPolicy.is_action_allowed(scan_result, "auto_quarantine")
            if allowed and identity_revalidated and has_strong:
                if self.auto_quarantine_malicious and self.remediation is not None and not deduplicated:
                    from sentinel.engine.response.remediation import RemediationActionType

                    plan = self.remediation.plan(
                        RemediationActionType.QUARANTINE,
                        Path(scan_result.path),
                        verdict=scan_result.verdict.value,
                        reason=scan_result.reason or "Verified malicious file",
                        authorized=True,
                    )
                    outcome = self.remediation.execute(plan)
                    if outcome.success:
                        stage = ResponseStage.CONTAIN_QUARANTINE
                        action_executed = True
                        rem_id = outcome.entry_id
                        rollback_avail = True
                        reason_code = "quarantined_strong_evidence"
                        reason = outcome.message
                    else:
                        stage = ResponseStage.RECOMMEND
                        reason_code = "quarantine_failed_fallback"
                        reason = outcome.message
                else:
                    stage = ResponseStage.BLOCK if self.enforce_mode else ResponseStage.RECOMMEND
                    reason_code = "strong_threat_policy_match"
            else:
                stage = ResponseStage.ALERT
                reason_code = "containment_gate_refused"
                reason = gate_reason
        elif scan_result.status in (FileOutcome.ERROR, FileOutcome.INACCESSIBLE, FileOutcome.UNSUPPORTED):
            stage = ResponseStage.OBSERVE
            reason_code = f"incomplete_{scan_result.status.value}"

        severity = (
            "critical"
            if scan_result.verdict == Verdict.MALICIOUS
            else ("high" if scan_result.verdict == Verdict.SUSPICIOUS else ("info" if scan_result.verdict == Verdict.CLEAN else "warning"))
        )
        self.timeline.append(
            event_id=ev_id,
            event_type="file_verdict",
            severity=severity,
            verdict=scan_result.verdict.value,
            stage=stage.value,
            target=target,
            process_pid=process_generation[0] if process_generation else None,
            process_create_time_100ns=process_generation[1] if process_generation else None,
            process_image=process_image,
            reason_code=reason_code,
            explanation=reason,
            policy_version=scan_result.policy_version,
            remediation_id=rem_id,
            metadata={"deduplicated": deduplicated, "strong_evidence": has_strong},
        )
        return StagedResponseDecision(
            decision_id=f"resp-{uuid.uuid4().hex[:12]}",
            event_id=ev_id,
            stage=stage,
            verdict=scan_result.verdict.value,
            policy_version=scan_result.policy_version,
            reason_code=reason_code,
            reason=reason,
            confidence="high" if has_strong else ("low" if scan_result.verdict == Verdict.SUSPICIOUS else "none"),
            action_executed=action_executed,
            enforce_mode=self.enforce_mode,
            identity_revalidated=identity_revalidated,
            strong_evidence_present=has_strong,
            target=target,
            process_generation=process_generation,
            remediation_entry_id=rem_id,
            rollback_available=rollback_avail,
            deduplicated=deduplicated,
        )

    def handle_registry_decision(
        self,
        reg_decision: Any,
        *,
        event_id: str = "",
        process_generation: Optional[tuple[int, int]] = None,
        process_image: str = "unknown",
    ) -> StagedResponseDecision:
        ev_id = event_id or getattr(reg_decision, "normalized_event_id", "") or f"reg-{uuid.uuid4().hex[:12]}"
        target = str(getattr(reg_decision, "key_path", "unknown"))
        matched = bool(getattr(reg_decision, "matched", False))
        eff = str(getattr(getattr(reg_decision, "effective_action", None), "value", "allow"))
        sev = str(getattr(reg_decision, "severity", "info"))
        dedupe_key = f"reg:{target}:{getattr(reg_decision, 'rule_id', '')}:{eff}"
        deduplicated = self._is_rate_limited(dedupe_key)

        if not matched or eff == "allow":
            stage = ResponseStage.OBSERVE
        elif eff == "block":
            stage = ResponseStage.BLOCK
        elif eff == "recommend":
            stage = ResponseStage.RECOMMEND
        elif eff == "alert":
            stage = ResponseStage.ALERT
        else:
            stage = ResponseStage.OBSERVE

        action_executed = stage == ResponseStage.BLOCK and bool(getattr(reg_decision, "enforce_mode", False))
        reason = str(getattr(reg_decision, "explanation", "") or "Registry event observed")
        reason_code = str(getattr(reg_decision, "reason_code", "") or "registry_audit")
        pol_ver = str(getattr(reg_decision, "policy_version", "2.0.0"))

        snap_id = str(getattr(reg_decision, "snapshot_id", "") or "") or None
        self.timeline.append(
            event_id=ev_id,
            event_type="registry_op",
            severity=sev if matched else "info",
            verdict="suspicious" if matched and eff != "allow" else "clean",
            stage=stage.value,
            target=target,
            process_pid=process_generation[0] if process_generation else None,
            process_create_time_100ns=process_generation[1] if process_generation else None,
            process_image=process_image,
            reason_code=reason_code,
            explanation=reason,
            policy_version=pol_ver,
            remediation_id=snap_id,
            metadata={
                "rule_id": getattr(reg_decision, "rule_id", ""),
                "audit_would_block": getattr(reg_decision, "audit_would_block", False),
                "conflict_explanation": getattr(reg_decision, "conflict_explanation", ""),
                "mitre_technique": getattr(reg_decision, "mitre_technique", ""),
                "snapshot_id": snap_id,
            },
        )
        return StagedResponseDecision(
            decision_id=f"resp-{uuid.uuid4().hex[:12]}",
            event_id=ev_id,
            stage=stage,
            verdict="suspicious" if matched and eff != "allow" else "clean",
            policy_version=pol_ver,
            reason_code=reason_code,
            reason=reason,
            confidence="medium" if matched and sev in ("high", "critical") else "low",
            action_executed=action_executed,
            enforce_mode=bool(getattr(reg_decision, "enforce_mode", False)),
            identity_revalidated=True,
            strong_evidence_present=False,
            target=target,
            process_generation=process_generation,
            remediation_entry_id=snap_id,
            rollback_available=bool(snap_id or getattr(reg_decision, "reversible_backup", False)),
            deduplicated=deduplicated,
        )

    def handle_memory_scan(
        self,
        mem_res: Any,
        *,
        event_id: str = "",
        process_generation: Optional[tuple[int, int]] = None,
        process_image: str = "unknown",
    ) -> StagedResponseDecision:
        pid = int(getattr(mem_res, "pid", 0) or 0)
        ev_id = event_id or f"mem-{pid}-{uuid.uuid4().hex[:8]}"
        verdict = getattr(mem_res, "verdict", Verdict.UNKNOWN)
        evidence = list(getattr(mem_res, "evidence", []) or [])
        has_strong = any(
            ev.strength in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG)
            and ev.category != "test_artifact"
            for ev in evidence
        )
        if verdict == Verdict.MALICIOUS and has_strong and getattr(mem_res, "inspection_complete", False):
            stage = ResponseStage.CONTAIN_QUARANTINE if self.enforce_mode else ResponseStage.RECOMMEND
        elif verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.TEST_ARTIFACT):
            stage = ResponseStage.ALERT
        else:
            stage = ResponseStage.OBSERVE

        sev = "critical" if verdict == Verdict.MALICIOUS else ("high" if verdict == Verdict.SUSPICIOUS else "info")
        reason = str(getattr(mem_res, "reason", "") or "Memory scan recorded")
        is_complete = bool(getattr(mem_res, "inspection_complete", False))
        incomplete_reasons = list(getattr(mem_res, "incomplete_reasons", ()) or ())
        auto_eligible = bool(getattr(mem_res, "auto_containment_eligible", False))
        reason_code = "memory_scan_incomplete" if not is_complete else "memory_yara_scan"
        self.timeline.append(
            event_id=ev_id,
            event_type="memory_scan",
            severity=sev,
            verdict=verdict.value,
            stage=stage.value,
            target=f"pid:{pid}",
            process_pid=pid if pid > 0 else None,
            process_create_time_100ns=process_generation[1] if process_generation else getattr(mem_res, "create_time_100ns", None),
            process_image=process_image,
            reason_code=reason_code,
            explanation=reason,
            policy_version="1.1.0",
            metadata={
                "regions_scanned": getattr(mem_res, "regions_scanned", 0),
                "regions_inaccessible": getattr(mem_res, "regions_inaccessible", 0),
                "coverage_ratio": getattr(mem_res, "coverage_ratio", None),
                "incomplete": not is_complete,
                "incomplete_reasons": incomplete_reasons,
                "auto_containment_eligible": auto_eligible,
            },
        )
        return StagedResponseDecision(
            decision_id=f"resp-{uuid.uuid4().hex[:12]}",
            event_id=ev_id,
            stage=stage,
            verdict=verdict.value,
            policy_version="1.1.0",
            reason_code=reason_code,
            reason=reason,
            confidence="high" if has_strong else "low",
            action_executed=False,
            enforce_mode=self.enforce_mode,
            identity_revalidated=bool(process_generation is not None),
            strong_evidence_present=has_strong,
            target=f"pid:{pid}",
            process_generation=process_generation,
            rollback_available=False,
        )

    def handle_network_event(
        self,
        wfp_decision: Any,
        *,
        event_id: str = "",
        process_generation: Optional[tuple[int, int]] = None,
        process_image: str = "unknown",
        enforce: bool = False,
    ) -> StagedResponseDecision:
        remote_addr = str(getattr(wfp_decision, "remote_addr", "") or "unknown")
        remote_port = int(getattr(wfp_decision, "remote_port", 0) or 0)
        remote_host = str(getattr(wfp_decision, "remote_host", "") or "")
        allowed = bool(getattr(wfp_decision, "allowed", True))
        reason = str(getattr(wfp_decision, "reason", "") or "Connection permitted")
        flagged = (not allowed) or (reason != "Connection permitted")
        target = f"{remote_host or remote_addr}:{remote_port}"
        ev_id = event_id or f"net-{uuid.uuid4().hex[:12]}"
        dedupe_key = f"net:{remote_addr}:{remote_port}:{allowed}"
        deduplicated = self._is_rate_limited(dedupe_key)

        if not flagged:
            stage = ResponseStage.OBSERVE
            verdict = "clean"
            sev = "info"
            reason_code = "wfp_connection_permitted"
        elif not allowed and enforce:
            stage = ResponseStage.BLOCK
            verdict = "suspicious"
            sev = "high"
            reason_code = "wfp_indicator_blocked"
        else:
            stage = ResponseStage.ALERT
            verdict = "suspicious"
            sev = "high"
            reason_code = "wfp_indicator_audit_alert"

        self.timeline.append(
            event_id=ev_id,
            event_type="network_connect",
            severity=sev,
            verdict=verdict,
            stage=stage.value,
            target=target,
            process_pid=process_generation[0] if process_generation else getattr(wfp_decision, "process_id", None),
            process_create_time_100ns=process_generation[1] if process_generation else None,
            process_image=process_image,
            reason_code=reason_code,
            explanation=reason,
            policy_version="2.0.0",
            metadata={
                "remote_addr": remote_addr,
                "remote_port": remote_port,
                "remote_host": remote_host,
                "outbound": bool(getattr(wfp_decision, "outbound", True)),
                "deduplicated": deduplicated,
            },
        )
        return StagedResponseDecision(
            decision_id=f"resp-{uuid.uuid4().hex[:12]}",
            event_id=ev_id,
            stage=stage,
            verdict=verdict,
            policy_version="2.0.0",
            reason_code=reason_code,
            reason=reason,
            confidence="medium" if flagged else "none",
            action_executed=bool(stage == ResponseStage.BLOCK and enforce),
            enforce_mode=bool(enforce),
            identity_revalidated=bool(process_generation is not None),
            strong_evidence_present=False,
            target=target,
            process_generation=process_generation,
            rollback_available=False,
            deduplicated=deduplicated,
        )

    def handle_behavior_chain(
        self,
        chain: dict[str, Any],
        *,
        event_id: str = "",
        process_generation: Optional[tuple[int, int]] = None,
        process_image: str = "unknown",
    ) -> StagedResponseDecision:
        chain_id = str(chain.get("chain_id") or "BEHAVIOR_CHAIN")
        severity = str(chain.get("severity") or "high")
        summary = str(chain.get("summary") or "Correlated multi-stage process activity")
        ev_id = event_id or f"beh-{uuid.uuid4().hex[:12]}"
        pid_part = f"{process_generation[0]}:{process_generation[1]}" if process_generation else "0:0"
        dedupe_key = f"chain:{chain_id}:{pid_part}"
        deduplicated = self._is_rate_limited(dedupe_key)
        stage = ResponseStage.RECOMMEND if severity in ("high", "critical") else ResponseStage.ALERT

        if not deduplicated:
            self.timeline.append(
                event_id=ev_id,
                event_type="behavior_chain",
                severity=severity,
                verdict="suspicious",
                stage=stage.value,
                target=process_image or f"pid:{pid_part}",
                process_pid=process_generation[0] if process_generation else None,
                process_create_time_100ns=process_generation[1] if process_generation else None,
                process_image=process_image,
                reason_code=chain_id.lower(),
                explanation=summary,
                policy_version="2.0.0",
                metadata=dict(chain),
            )
        return StagedResponseDecision(
            decision_id=f"resp-{uuid.uuid4().hex[:12]}",
            event_id=ev_id,
            stage=stage,
            verdict="suspicious",
            policy_version="2.0.0",
            reason_code=chain_id.lower(),
            reason=summary,
            confidence="medium",
            action_executed=False,
            enforce_mode=self.enforce_mode,
            identity_revalidated=bool(process_generation is not None),
            strong_evidence_present=False,
            target=process_image or f"pid:{pid_part}",
            process_generation=process_generation,
            rollback_available=False,
            deduplicated=deduplicated,
        )


__all__ = [
    "IncidentRecord",
    "IncidentTimeline",
    "ResponseStage",
    "StagedResponseDecision",
    "UnifiedResponseCoordinator",
]
