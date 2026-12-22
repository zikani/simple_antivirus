"""Explicit, versioned, explainable verdict policy for Sentinel Core."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    Verdict,
)

POLICY_VERSION = "1.3.0"

_VALID_REMEDIATION_ACTIONS = frozenset({"auto_quarantine", "quarantine", "block", "restore", "delete"})


def _is_trusted_threat_evidence(ev: DetectionEvidence, *, now: datetime | None = None) -> bool:
    """Require an active, reviewed, sufficiently confident definition for feed-backed threats.

    Legacy built-in detector evidence without definition metadata retains its existing
    strength semantics. Once an evidence item claims a definition/tier, its lifecycle
    and provenance become mandatory before it can support a MALICIOUS verdict.
    """
    if ev.strength not in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG):
        return False
    tier = str(ev.validation_tier or ev.metadata.get("validation_tier") or "").strip().lower()
    definition_id = str(ev.definition_id or "").strip()
    if not tier and not definition_id:
        return True
    if str(ev.detector_trust or "unknown").strip().lower() not in {"builtin", "trusted", "verified"}:
        return False

    raw_review_status = ev.metadata.get("review_status")
    if raw_review_status is None or str(raw_review_status).strip().lower() != "verified":
        return False
    if bool(ev.metadata.get("revoked", False)):
        return False
    if tier not in {"upstream_feed", "locally_curated", "independently_validated"}:
        return False

    confidence = str(
        ev.confidence if ev.confidence != "unknown" else ev.metadata.get("confidence", "")
    ).strip().lower()
    if confidence not in {"high", "medium"}:
        return False
    if tier == "upstream_feed" and confidence != "high":
        return False

    expires_at = str(ev.metadata.get("expires_at") or "").strip()
    if expires_at:
        try:
            expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            current = now or datetime.now(timezone.utc)
            if current.tzinfo is None:
                current = current.replace(tzinfo=timezone.utc)
            if current >= expiry:
                return False
        except ValueError:
            return False
    return True


def _summarize_evidence(evidence: list[DetectionEvidence]) -> tuple[dict[str, Any], ...]:
    return tuple(
        {
            "engine": ev.engine,
            "engine_version": ev.engine_version,
            "detector_id": ev.detector_id or ev.engine,
            "detector_version": ev.detector_version or ev.engine_version,
            "detector_trust": ev.detector_trust,
            "identifier": ev.identifier,
            "definition_id": ev.definition_id or ev.identifier,
            "category": ev.category,
            "strength": ev.strength.value,
            "confidence": ev.confidence,
            "source": ev.source,
            "reference": ev.reference,
            "validation_tier": ev.validation_tier,
            "definition_version": ev.definition_version,
        }
        for ev in evidence[:8]
    )


@dataclass(frozen=True)
class VerdictDecision:
    status: FileOutcome
    verdict: Verdict
    reason: str
    auto_quarantine_eligible: bool
    policy_version: str = POLICY_VERSION
    reason_code: str = "clean"
    confidence: str = "none"
    evidence_summary: tuple[dict[str, Any], ...] = ()


class VerdictPolicy:
    """
    Combines independent detector evidence into a deterministic verdict.

    Principles:
    1. Exact EICAR test artifacts are classified as TEST_ARTIFACT (never malware family, never auto-quarantined).
    2. Verified exact SHA-256 matches or strong validated malware rules are MALICIOUS.
    3. Correlated evidence from the same detector/category is deduplicated so it cannot inflate verdicts.
    4. Weak contextual indicators (filename, extension, folder location, unsigned PE) alone NEVER produce
       MALICIOUS and NEVER authorize automatic quarantine.
    5. Multiple independent non-weak indicators or strong script/masquerade/PE evidence yield SUSPICIOUS.
    6. Incomplete, inaccessible, skipped, unsupported, cancelled, or error outcomes never authorize destructive actions.
    """

    version = POLICY_VERSION

    @classmethod
    def evaluate(cls, evidence: list[DetectionEvidence]) -> VerdictDecision:
        if not evidence:
            return VerdictDecision(
                status=FileOutcome.CLEAN,
                verdict=Verdict.CLEAN,
                reason="",
                auto_quarantine_eligible=False,
                reason_code="clean",
                confidence="none",
                evidence_summary=(),
            )

        # Deduplicate only the same detector's repeat report for the same definition.
        # Distinct definition IDs or provenance sources remain visible to aggregation.
        unique_evidence: list[DetectionEvidence] = []
        seen_keys: set[tuple[str, str, str, str, str]] = set()
        for item in evidence:
            key = (
                item.detector_id or item.engine,
                item.category,
                item.definition_id or item.identifier,
                item.source or "",
                item.reference or "",
            )
            if key not in seen_keys:
                seen_keys.add(key)
                unique_evidence.append(item)

        summary_items = _summarize_evidence(unique_evidence)

        # 1. Explicit test artifact (EICAR) takes precedence as safe verification signal
        test_hits = [e for e in unique_evidence if e.category == "test_artifact"]
        if test_hits:
            return VerdictDecision(
                status=FileOutcome.TEST_ARTIFACT,
                verdict=Verdict.TEST_ARTIFACT,
                reason=test_hits[0].description,
                auto_quarantine_eligible=False,
                reason_code="test_artifact_eicar",
                confidence="definitive",
                evidence_summary=summary_items,
            )

        # 2. Definitive / strong evidence (verified SHA-256 malware hash or validated malware YARA rule)
        definitive_hits = [
            e for e in unique_evidence if _is_trusted_threat_evidence(e)
        ]
        if definitive_hits:
            primary = sorted(
                definitive_hits,
                key=lambda e: 0 if e.strength == EvidenceStrength.DEFINITIVE else 1,
            )[0]
            is_def = primary.strength == EvidenceStrength.DEFINITIVE
            return VerdictDecision(
                status=FileOutcome.MALICIOUS,
                verdict=Verdict.MALICIOUS,
                reason=primary.description,
                auto_quarantine_eligible=True,
                reason_code="definitive_threat_evidence" if is_def else "strong_threat_evidence",
                confidence="definitive" if is_def else "high",
                evidence_summary=summary_items,
            )

        # 3. Moderate evidence grouped by independent signal categories
        # Untrusted definition-backed strong claims are downgraded to review-only
        # moderate evidence. They remain visible and can contribute to suspicion, but
        # cannot independently authorize MALICIOUS or automatic response.
        moderate_hits = [
            e for e in unique_evidence
            if e.strength == EvidenceStrength.MODERATE
            or (
                e.strength in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG)
                and not _is_trusted_threat_evidence(e)
            )
        ]
        weak_hits = [e for e in unique_evidence if e.strength == EvidenceStrength.WEAK_CONTEXT]

        distinct_moderate_engines = {e.engine for e in moderate_hits}
        distinct_moderate_categories = {e.category for e in moderate_hits}

        if len(distinct_moderate_engines) >= 2 or len(distinct_moderate_categories) >= 2:
            summary_desc = "; ".join(e.description for e in moderate_hits[:3])
            return VerdictDecision(
                status=FileOutcome.SUSPICIOUS,
                verdict=Verdict.SUSPICIOUS,
                reason=summary_desc,
                auto_quarantine_eligible=False,
                reason_code="multiple_moderate_indicators",
                confidence="medium",
                evidence_summary=summary_items,
            )

        if len(moderate_hits) == 1 and weak_hits:
            # A moderate static indicator paired with contextual signal (e.g., PE mismatch + double ext)
            summary_desc = f"{moderate_hits[0].description}; {weak_hits[0].description}"
            return VerdictDecision(
                status=FileOutcome.SUSPICIOUS,
                verdict=Verdict.SUSPICIOUS,
                reason=summary_desc,
                auto_quarantine_eligible=False,
                reason_code="moderate_with_weak_context",
                confidence="medium",
                evidence_summary=summary_items,
            )

        if moderate_hits:
            # Single moderate static finding without definitive proof -> suspicious for review
            return VerdictDecision(
                status=FileOutcome.SUSPICIOUS,
                verdict=Verdict.SUSPICIOUS,
                reason=moderate_hits[0].description,
                auto_quarantine_eligible=False,
                reason_code="single_moderate_indicator",
                confidence="low",
                evidence_summary=summary_items,
            )

        # 4. Weak contextual indicators alone (e.g. .exe in Downloads, filename similarity, unsigned PE)
        # Do NOT classify as malicious or even suspicious on benign files from weak signals alone.
        return VerdictDecision(
            status=FileOutcome.CLEAN,
            verdict=Verdict.CLEAN,
            reason="",
            auto_quarantine_eligible=False,
            reason_code="weak_context_only",
            confidence="none",
            evidence_summary=summary_items,
        )

    @classmethod
    def is_auto_quarantine_allowed(cls, result: FileScanResult) -> bool:
        """Automatic quarantine is strictly limited to verified MALICIOUS results with strong/definitive proof."""
        allowed, _reason = cls.is_action_allowed(result, "auto_quarantine")
        return allowed

    @classmethod
    def is_action_allowed(cls, result: FileScanResult, action: str) -> tuple[bool, str]:
        """Explicitly gate every response action against status, verdict, evidence strength, and identity integrity."""
        act = str(action).strip().lower()
        if act not in _VALID_REMEDIATION_ACTIONS:
            return False, f"Unknown remediation action: {action!r}"

        if act == "restore":
            return True, "Quarantined item restore is evaluated against vault integrity and confirmation."

        non_actionable_statuses = (
            FileOutcome.CLEAN,
            FileOutcome.SKIPPED,
            FileOutcome.UNSUPPORTED,
            FileOutcome.INACCESSIBLE,
            FileOutcome.ERROR,
            FileOutcome.CANCELLED,
        )
        if result.status in non_actionable_statuses or result.verdict in (Verdict.CLEAN, Verdict.UNKNOWN):
            return False, (
                f"Action '{act}' refused for outcome status={result.status.value}, verdict={result.verdict.value}."
            )

        if not result.file_identity_verified or not result.snapshot_consistent:
            return False, (
                f"Action '{act}' refused because file identity or snapshot consistency could not be verified."
            )

        has_strong_or_definitive = any(
            ev.category != "test_artifact" and _is_trusted_threat_evidence(ev)
            for ev in result.evidence
        )

        if act in ("auto_quarantine", "block"):
            if result.status != FileOutcome.MALICIOUS or result.verdict != Verdict.MALICIOUS:
                return False, f"Action '{act}' requires verified MALICIOUS outcome (got {result.verdict.value})."
            if not has_strong_or_definitive:
                return False, f"Action '{act}' refused: lacks definitive or strong non-test threat evidence."
            return True, "Authorized by definitive or strong malicious evidence."

        if act == "quarantine":
            if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.TEST_ARTIFACT):
                if result.verdict == Verdict.SUSPICIOUS and not any(
                    ev.strength in (EvidenceStrength.MODERATE, EvidenceStrength.STRONG, EvidenceStrength.DEFINITIVE)
                    for ev in result.evidence
                ):
                    return False, "Quarantine refused: weak contextual evidence alone cannot quarantine."
                return True, f"Manual/confirmed quarantine permitted for verdict={result.verdict.value}."
            return False, f"Quarantine refused for verdict={result.verdict.value}."

        if act == "delete":
            if result.status != FileOutcome.MALICIOUS or result.verdict != Verdict.MALICIOUS:
                return False, "Permanent delete policy requires verified MALICIOUS verdict."
            if not has_strong_or_definitive:
                return False, "Permanent delete policy refused without definitive/strong evidence."
            return True, "Confirmed destructive delete permitted with strong malicious evidence."

        return False, "Action denied by default fail-closed policy."

    @classmethod
    def explain(cls, result: FileScanResult) -> dict[str, Any]:
        """Return a structured, user-facing explanation of the result and permitted response actions."""
        auto_ok, auto_reason = cls.is_action_allowed(result, "auto_quarantine")
        quar_ok, quar_reason = cls.is_action_allowed(result, "quarantine")
        del_ok, del_reason = cls.is_action_allowed(result, "delete")
        return {
            "policy_version": cls.version,
            "path": str(result.path),
            "status": result.status.value,
            "verdict": result.verdict.value,
            "reason": result.reason,
            "inspection_complete": result.inspection_complete,
            "completeness": result.completeness.value,
            "file_identity_verified": result.file_identity_verified,
            "snapshot_consistent": result.snapshot_consistent,
            "actions": {
                "auto_quarantine": {"allowed": auto_ok, "reason": auto_reason},
                "quarantine": {"allowed": quar_ok, "reason": quar_reason},
                "delete": {"allowed": del_ok, "reason": del_reason},
            },
            "evidence_provenance": list(_summarize_evidence(result.evidence)),
        }
