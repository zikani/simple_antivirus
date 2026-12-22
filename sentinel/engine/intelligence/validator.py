"""Validation helpers for Sentinel Core threat intelligence."""

from __future__ import annotations

import re
from typing import Any

from sentinel.engine.errors import ValidationError

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:  # pragma: no cover
    yara = None
    YARA_AVAILABLE = False

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_META_ASSIGN_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"\s*$')
_SHORT_LITERAL_RE = re.compile(r'^\s*\$[A-Za-z0-9_]*\s*=\s*"([^"]{1,3})"\s*(?:nocase|ascii|wide|\s)*$')

ALLOWED_REVIEW_STATUSES = frozenset({"verified", "experimental", "disabled", "revoked"})
ALLOWED_CONFIDENCE_LEVELS = frozenset({"high", "medium", "low"})
ALLOWED_VALIDATION_TIERS = frozenset(
    {"upstream_feed", "locally_curated", "independently_validated", "test_only"}
)

# Known trivial / empty digests that must never be shipped as malware indicators
DISALLOWED_TRIVIAL_SHA256 = frozenset(
    {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # empty file
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",  # "a"
        "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92",  # "123456"
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",  # "test"
    }
)


def parse_yara_metadata(rule_content: str) -> dict[str, str]:
    """Extract normalized key/value string pairs from a YARA rule's meta section."""
    meta: dict[str, str] = {}
    in_meta = False
    for line in rule_content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped.startswith("meta:"):
            in_meta = True
            continue
        if stripped.startswith(("strings:", "condition:")):
            in_meta = False
            continue
        if in_meta:
            m = _META_ASSIGN_RE.match(stripped)
            if m:
                meta[m.group(1).strip().lower()] = m.group(2).strip()
    return meta


def validate_sha256(hash_value: str) -> str:
    """Validate and normalize a 64-character hexadecimal SHA-256 digest."""
    if not isinstance(hash_value, str):
        raise ValidationError("SHA-256 digest must be a string.")
    normalized = hash_value.strip().lower()
    if not _SHA256_RE.fullmatch(normalized):
        raise ValidationError(f"Invalid SHA-256 digest format: {hash_value!r}")
    if normalized in DISALLOWED_TRIVIAL_SHA256:
        raise ValidationError("Trivial or empty-content digest cannot be registered as malware.")
    return normalized


def validate_yara_rule(
    rule_name: str,
    rule_content: str,
    *,
    require_provenance: bool = False,
) -> None:
    """Validate YARA rule syntax, optional provenance metadata, and broad-pattern safety."""
    if not isinstance(rule_name, str) or not rule_name.strip():
        raise ValidationError("YARA rule name must be a non-empty string.")
    if not isinstance(rule_content, str) or not rule_content.strip():
        raise ValidationError(f"YARA rule {rule_name!r} content cannot be empty.")

    if require_provenance:
        meta = parse_yara_metadata(rule_content)
        if not meta.get("source"):
            raise ValidationError(f"YARA rule {rule_name!r} is missing provenance 'source'.")
        if not meta.get("rationale"):
            raise ValidationError(f"YARA rule {rule_name!r} is missing provenance 'rationale'.")
        severity = meta.get("severity", "suspicious").lower()
        if severity not in ("test_artifact", "malicious", "high", "suspicious"):
            raise ValidationError(f"YARA rule {rule_name!r} has unsupported severity {severity!r}.")
        for line in rule_content.splitlines():
            if _SHORT_LITERAL_RE.match(line):
                raise ValidationError(
                    f"YARA rule {rule_name!r} uses an overly short (<4 byte) string literal."
                )
        structural_findings = lint_yara_rule_structure(rule_name, rule_content)
        if structural_findings:
            raise ValidationError(
                f"YARA rule {rule_name!r} failed structural safety checks: "
                + "; ".join(structural_findings)
            )

    if YARA_AVAILABLE and yara is not None:
        try:
            yara.compile(sources={rule_name: rule_content})
        except Exception as exc:
            raise ValidationError(f"YARA rule {rule_name!r} failed compilation: {exc}") from exc


def parse_version(version_str: str) -> tuple[int, int, int]:
    """Parse version string (e.g. '1.2.3') into comparable integer tuple."""
    if not isinstance(version_str, str):
        raise ValidationError("Version must be a string.")
    match = _SEMVER_RE.match(version_str.strip())
    if not match:
        raise ValidationError(f"Invalid semantic version string: {version_str!r}")
    major = int(match.group(1) or 0)
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def validate_iso_timestamp(value: str, *, field_name: str = "timestamp") -> str:
    """Validate optional ISO-8601 timestamp string."""
    cleaned = str(value or "").strip()
    if not cleaned:
        return ""
    from datetime import datetime

    try:
        datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"Invalid {field_name} ISO timestamp: {cleaned!r}") from exc
    return cleaned


def validate_definition_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Validate a single SHA-256 definition entry with provenance, tier, and lifecycle fields."""
    if not isinstance(entry, dict):
        raise ValidationError("Definition entry must be a JSON object.")

    sha256 = validate_sha256(str(entry.get("sha256", "")))
    category = str(entry.get("category", "malware")).strip() or "malware"
    family = str(entry.get("family", category)).strip() or category
    source = str(entry.get("source", "")).strip()
    identifier = str(entry.get("identifier", sha256[:16])).strip()
    definition_id = str(entry.get("definition_id", f"sha256:{sha256[:16]}")).strip()
    version = str(entry.get("version", "1.0.0")).strip()
    added_at = validate_iso_timestamp(entry.get("added_at", ""), field_name="added_at")
    expires_at = validate_iso_timestamp(entry.get("expires_at", ""), field_name="expires_at")
    review_status = str(entry.get("review_status", "verified")).strip().lower()
    confidence = str(entry.get("confidence", "high")).strip().lower()
    default_tier = "test_only" if category == "test_artifact" else "upstream_feed"
    validation_tier = str(entry.get("validation_tier", default_tier)).strip().lower()
    reference = str(entry.get("reference", "")).strip()
    superseded_by = str(entry.get("superseded_by", "")).strip()
    license_id = str(entry.get("license", "")).strip()
    revoked = bool(entry.get("revoked", False) or review_status == "revoked")

    if not source:
        raise ValidationError(f"Definition {sha256[:12]} is missing provenance 'source'.")
    if review_status not in ALLOWED_REVIEW_STATUSES:
        raise ValidationError(f"Invalid review_status {review_status!r} for {sha256[:12]}.")
    if confidence not in ALLOWED_CONFIDENCE_LEVELS:
        raise ValidationError(f"Invalid confidence {confidence!r} for {sha256[:12]}.")
    if validation_tier not in ALLOWED_VALIDATION_TIERS:
        raise ValidationError(f"Invalid validation_tier {validation_tier!r} for {sha256[:12]}.")

    parse_version(version)
    return {
        "sha256": sha256,
        "definition_id": definition_id,
        "category": category,
        "family": family,
        "source": source,
        "identifier": identifier,
        "version": version,
        "added_at": added_at,
        "expires_at": expires_at,
        "review_status": "revoked" if revoked else review_status,
        "confidence": confidence,
        "validation_tier": validation_tier,
        "reference": reference,
        "superseded_by": superseded_by,
        "license": license_id,
        "revoked": revoked,
    }


_STRING_DEF_RE = re.compile(r'^\s*(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"')
_ANY_OF_THEM_RE = re.compile(r'\bany\s+of\s+them\b', re.IGNORECASE)
_SINGLE_VAR_COND_RE = re.compile(r'^\s*(\$[A-Za-z0-9_]+)\s*$')


def lint_yara_rule_structure(rule_name: str, rule_content: str) -> list[str]:
    """Return structural quality warnings for overly broad YARA rules (Section 15.2).

    Flags rules that can match on a single short (<6 byte) literal or an unrestricted
    ``any of them`` condition over short literals unless explicitly marked with
    ``review_status = "verified"`` and a non-empty ``rationale``.
    """
    if not isinstance(rule_content, str) or not rule_content.strip():
        return [f"{rule_name}: empty rule content"]

    meta = parse_yara_metadata(rule_content)
    reviewed_exception = (
        meta.get("review_status", "").lower() == "verified"
        and bool(meta.get("rationale", "").strip())
    )

    literals: dict[str, str] = {}
    condition_lines: list[str] = []
    section = ""
    for line in rule_content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped.startswith("meta:"):
            section = "meta"
            continue
        if stripped.startswith("strings:"):
            section = "strings"
            continue
        if stripped.startswith("condition:"):
            section = "condition"
            rest = stripped[len("condition:"):].strip()
            if rest:
                condition_lines.append(rest)
            continue
        if section == "strings":
            m = _STRING_DEF_RE.match(stripped)
            if m:
                literals[m.group(1)] = m.group(2)
        elif section == "condition":
            # Strip trailing closing brace of rule body
            cleaned = stripped.rstrip("}").strip()
            if cleaned:
                condition_lines.append(cleaned)

    condition_text = " ".join(condition_lines).strip()
    if not condition_text:
        return [f"{rule_name}: missing condition expression"]

    findings: list[str] = []
    short_vars = [name for name, val in literals.items() if len(val) < 6]

    single_match = _SINGLE_VAR_COND_RE.match(condition_text)
    if single_match and single_match.group(1) in short_vars:
        findings.append(
            f"{rule_name}: condition matches solely on short literal {single_match.group(1)}"
        )

    if _ANY_OF_THEM_RE.search(condition_text) and short_vars:
        findings.append(
            f"{rule_name}: unrestricted 'any of them' includes short literal(s): {', '.join(sorted(short_vars))}"
        )

    if reviewed_exception:
        return []
    return findings


def validate_contextual_indicator(entry: dict[str, Any]) -> dict[str, Any]:
    """Validate a contextual indicator and enforce ``weak_context`` strength (Section 15.3)."""
    if not isinstance(entry, dict):
        raise ValidationError("Contextual indicator entry must be a JSON object.")

    kind = str(entry.get("kind", "")).strip()
    value = str(entry.get("value", "")).strip()
    source = str(entry.get("source", "")).strip()
    strength = str(entry.get("strength", "weak_context")).strip().lower()
    review_status = str(entry.get("review_status", "verified")).strip().lower()
    rationale = str(entry.get("rationale", "")).strip()
    license_id = str(entry.get("license", "")).strip()
    added_at = validate_iso_timestamp(entry.get("added_at", ""), field_name="added_at")
    expires_at = validate_iso_timestamp(entry.get("expires_at", ""), field_name="expires_at")
    superseded_by = str(entry.get("superseded_by", "")).strip()
    revoked = bool(entry.get("revoked", False) or review_status == "revoked")

    if not kind or not value:
        raise ValidationError("Contextual indicator requires non-empty 'kind' and 'value'.")
    if not source:
        raise ValidationError(f"Contextual indicator {kind}:{value!r} is missing 'source'.")
    if review_status not in ALLOWED_REVIEW_STATUSES:
        raise ValidationError(f"Invalid review_status {review_status!r} for contextual indicator.")
    if strength != "weak_context":
        if not (review_status == "verified" and rationale):
            raise ValidationError(
                f"Contextual indicator {kind}:{value!r} must use strength='weak_context' "
                "unless explicitly verified with a documented rationale."
            )

    return {
        "kind": kind,
        "value": value,
        "description": str(entry.get("description", "")).strip(),
        "source": source,
        "license": license_id,
        "strength": strength,
        "review_status": "revoked" if revoked else review_status,
        "rationale": rationale,
        "added_at": added_at,
        "expires_at": expires_at,
        "superseded_by": superseded_by,
        "revoked": revoked,
    }


def analyze_definition_sources(data: dict[str, Any]) -> dict[str, Any]:
    """Compute per-source counts, duplicate overlap, and freshness age (Section 15.4)."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    seen_hashes: dict[str, str] = {}
    per_source: dict[str, dict[str, Any]] = {}
    total_entries = 0
    duplicate_entries = 0
    rejected_entries = 0

    for raw in data.get("verified_definitions", []) or []:
        total_entries += 1
        if not isinstance(raw, dict):
            rejected_entries += 1
            continue
        source = str(raw.get("source", "unknown")).strip() or "unknown"
        digest = str(raw.get("sha256", "")).strip().lower()
        added_at = str(raw.get("added_at", "")).strip()
        bucket = per_source.setdefault(
            source,
            {
                "total": 0,
                "unique": 0,
                "duplicates": 0,
                "newest_entry": "",
                "newest_age_days": None,
                "has_license": 0,
            },
        )
        bucket["total"] += 1
        if str(raw.get("license", "")).strip():
            bucket["has_license"] += 1
        if digest in seen_hashes:
            bucket["duplicates"] += 1
            duplicate_entries += 1
        else:
            seen_hashes[digest] = source
            bucket["unique"] += 1
        if added_at:
            try:
                dt = datetime.fromisoformat(added_at.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                prev = bucket["newest_entry"]
                if not prev:
                    bucket["newest_entry"] = dt.isoformat()
                    bucket["newest_age_days"] = max(0.0, (now - dt).total_seconds() / 86400.0)
                else:
                    prev_dt = datetime.fromisoformat(prev)
                    if dt > prev_dt:
                        bucket["newest_entry"] = dt.isoformat()
                        bucket["newest_age_days"] = max(0.0, (now - dt).total_seconds() / 86400.0)
            except ValueError:
                rejected_entries += 1

    return {
        "total_entries": total_entries,
        "unique_entries": len(seen_hashes),
        "duplicate_entries": duplicate_entries,
        "rejected_entries": rejected_entries,
        "sources": per_source,
    }
