"""Explicit, versioned, explainable verdict policy for Sentinel Core."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    Verdict,
)

POLICY_VERSION = "1.0.0"


@dataclass(frozen=True)
class VerdictDecision:
    status: FileOutcome
    verdict: Verdict
    reason: str
    auto_quarantine_eligible: bool
    policy_version: str = POLICY_VERSION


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
            )

        # Deduplicate correlated evidence within (engine, category, identifier)
        unique_evidence: list[DetectionEvidence] = []
        seen_keys: set[tuple[str, str, str]] = set()
        for item in evidence:
            key = (item.engine, item.category, item.identifier)
            if key not in seen_keys:
                seen_keys.add(key)
                unique_evidence.append(item)

        # 1. Explicit test artifact (EICAR) takes precedence as safe verification signal
        test_hits = [e for e in unique_evidence if e.category == "test_artifact"]
        if test_hits:
            return VerdictDecision(
                status=FileOutcome.TEST_ARTIFACT,
                verdict=Verdict.TEST_ARTIFACT,
                reason=test_hits[0].description,
                auto_quarantine_eligible=False,
            )

        # 2. Definitive / strong evidence (verified SHA-256 malware hash or validated malware YARA rule)
        definitive_hits = [
            e
            for e in unique_evidence
            if e.strength in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG)
        ]
        if definitive_hits:
            primary = sorted(
                definitive_hits,
                key=lambda e: 0 if e.strength == EvidenceStrength.DEFINITIVE else 1,
            )[0]
            return VerdictDecision(
                status=FileOutcome.MALICIOUS,
                verdict=Verdict.MALICIOUS,
                reason=primary.description,
                auto_quarantine_eligible=True,
            )

        # 3. Moderate evidence grouped by independent signal categories
        moderate_hits = [e for e in unique_evidence if e.strength == EvidenceStrength.MODERATE]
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
            )

        if len(moderate_hits) == 1 and weak_hits:
            # A moderate static indicator paired with contextual signal (e.g., PE mismatch + double ext)
            summary_desc = f"{moderate_hits[0].description}; {weak_hits[0].description}"
            return VerdictDecision(
                status=FileOutcome.SUSPICIOUS,
                verdict=Verdict.SUSPICIOUS,
                reason=summary_desc,
                auto_quarantine_eligible=False,
            )

        if moderate_hits:
            # Single moderate static finding without definitive proof -> suspicious for review
            return VerdictDecision(
                status=FileOutcome.SUSPICIOUS,
                verdict=Verdict.SUSPICIOUS,
                reason=moderate_hits[0].description,
                auto_quarantine_eligible=False,
            )

        # 4. Weak contextual indicators alone (e.g. .exe in Downloads, filename similarity, unsigned PE)
        # Do NOT classify as malicious or even suspicious on benign files from weak signals alone.
        return VerdictDecision(
            status=FileOutcome.CLEAN,
            verdict=Verdict.CLEAN,
            reason="",
            auto_quarantine_eligible=False,
        )

    @classmethod
    def is_auto_quarantine_allowed(cls, result: FileScanResult) -> bool:
        """Automatic quarantine is strictly limited to MALICIOUS outcomes."""
        return result.status == FileOutcome.MALICIOUS and result.verdict == Verdict.MALICIOUS
