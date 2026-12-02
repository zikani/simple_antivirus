"""Malware family classification helpers aggregating detection evidence provenance."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sentinel.engine.models import DetectionEvidence, EvidenceStrength


@dataclass(frozen=True)
class FamilyClassification:
    """Normalized malware family attribution derived from scan evidence."""

    family: str
    category: str
    confidence: str
    source_engine: str
    identifier: str


def classify_evidence_family(evidence: list[DetectionEvidence]) -> Optional[FamilyClassification]:
    """
    Determine the highest-confidence malware family classification from evidence items.
    Prefers definitive SHA-256 attribution, followed by YARA family tags and behavioral signals.
    """
    if not evidence:
        return None

    ordered = sorted(
        evidence,
        key=lambda ev: (
            {
                EvidenceStrength.DEFINITIVE: 4,
                EvidenceStrength.STRONG: 3,
                EvidenceStrength.MODERATE: 2,
                EvidenceStrength.WEAK_CONTEXT: 1,
            }.get(ev.strength, 0),
            1 if ev.metadata.get("family") else 0,
        ),
        reverse=True,
    )

    for ev in ordered:
        fam = str(ev.metadata.get("family") or "").strip()
        if fam:
            conf = (
                "high"
                if ev.strength in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG)
                else "medium"
            )
            return FamilyClassification(
                family=fam,
                category=ev.category,
                confidence=conf,
                source_engine=ev.engine,
                identifier=ev.identifier,
            )

    top = ordered[0]
    if top.strength in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG, EvidenceStrength.MODERATE):
        return FamilyClassification(
            family=top.identifier,
            category=top.category,
            confidence="medium" if top.strength == EvidenceStrength.MODERATE else "high",
            source_engine=top.engine,
            identifier=top.identifier,
        )
    return None
