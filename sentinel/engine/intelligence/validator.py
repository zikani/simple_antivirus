"""Validation helpers for Sentinel Core threat intelligence."""

from __future__ import annotations

import re
from typing import Any

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:  # pragma: no cover
    yara = None
    YARA_AVAILABLE = False

from sentinel.engine.errors import ValidationError

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?")

# Known trivial / empty digests that must never be shipped as malware indicators
DISALLOWED_TRIVIAL_SHA256 = frozenset(
    {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # empty file
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",  # "a"
        "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92",  # "123456"
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",  # "test"
    }
)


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


def validate_yara_rule(rule_name: str, rule_content: str) -> None:
    """Validate YARA rule syntax by compiling it in isolation."""
    if not isinstance(rule_name, str) or not rule_name.strip():
        raise ValidationError("YARA rule name must be a non-empty string.")
    if not isinstance(rule_content, str) or not rule_content.strip():
        raise ValidationError(f"YARA rule {rule_name!r} content cannot be empty.")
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


def validate_definition_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Validate a single SHA-256 definition entry with provenance fields."""
    if not isinstance(entry, dict):
        raise ValidationError("Definition entry must be a JSON object.")

    sha256 = validate_sha256(str(entry.get("sha256", "")))
    category = str(entry.get("category", "malware")).strip() or "malware"
    family = str(entry.get("family", category)).strip() or category
    source = str(entry.get("source", "")).strip()
    identifier = str(entry.get("identifier", sha256[:16])).strip()
    version = str(entry.get("version", "1.0.0")).strip()
    added_at = str(entry.get("added_at", "")).strip()
    review_status = str(entry.get("review_status", "verified")).strip().lower()

    if not source:
        raise ValidationError(f"Definition {sha256[:12]} is missing provenance 'source'.")
    if review_status not in ("verified", "experimental", "disabled"):
        raise ValidationError(f"Invalid review_status {review_status!r} for {sha256[:12]}.")

    parse_version(version)
    return {
        "sha256": sha256,
        "category": category,
        "family": family,
        "source": source,
        "identifier": identifier,
        "version": version,
        "added_at": added_at,
        "review_status": review_status,
    }
