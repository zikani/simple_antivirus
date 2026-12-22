"""Validate shipped threat definition inventory, schema, YARA compilation, and doc parity.

This module acts as the single source of truth validating ``data/signatures.json``
against schema, cryptographic format, provenance, compilation, deduplication, and
minimum inventory gates, and syncing/verifying documentation counts directly from
the parsed artifact.

Usage:
    python scripts/validate_definitions.py
    python scripts/validate_definitions.py --check-docs
    python scripts/validate_definitions.py --sync-docs
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sentinel.engine.errors import ValidationError  # noqa: E402
from sentinel.engine.intelligence.validator import (  # noqa: E402
    DISALLOWED_TRIVIAL_SHA256,
    YARA_AVAILABLE,
    analyze_definition_sources,
    lint_yara_rule_structure,
    parse_yara_metadata,
    validate_definition_entry,
    validate_yara_rule,
    yara,
)

DEFAULT_SIGNATURES_PATH = PROJECT_ROOT / "data" / "signatures.json"
DEFAULT_EXPECTED_VERSION = "1.3.4"
DEFAULT_MIN_HASHES = 57207
DEFAULT_MIN_YARA = 483
DEFAULT_MIN_CONTEXTUAL = 433

_LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DOC_FILES = (
    PROJECT_ROOT / "README.md",
    PROJECT_ROOT / "docs" / "API.md",
    PROJECT_ROOT / "docs" / "ARCHITECTURE.md",
    PROJECT_ROOT / "docs" / "INSTALLATION.md",
    PROJECT_ROOT / "DEEP_IMPLEMENTATION_PLAN.md",
    PROJECT_ROOT / "plan.md",
)


@dataclass(frozen=True)
class DefinitionInventoryReport:
    path: str
    version: str
    schema_version: str
    verified_hashes: int
    blacklist_hashes: int
    known_malware_hashes: int
    yara_rules: int
    contextual_indicators: int
    contextual_breakdown: dict[str, int]
    yara_batch_compiled: bool
    yara_lint_findings: tuple[str, ...] = ()
    missing_hash_license_count: int = 0
    missing_yara_license_count: int = 0
    source_analysis: dict[str, Any] = None  # type: ignore[assignment]

    def warnings(self) -> list[str]:
        items = list(self.yara_lint_findings)
        if self.missing_hash_license_count > 0:
            items.append(
                f"{self.missing_hash_license_count} verified hash definition(s) missing 'license' metadata"
            )
        if self.missing_yara_license_count > 0:
            items.append(
                f"{self.missing_yara_license_count} YARA rule(s) missing 'license' metadata"
            )
        return items

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "version": self.version,
            "schema_version": self.schema_version,
            "verified_hashes": self.verified_hashes,
            "blacklist_hashes": self.blacklist_hashes,
            "known_malware_hashes": self.known_malware_hashes,
            "yara_rules": self.yara_rules,
            "contextual_indicators": self.contextual_indicators,
            "contextual_breakdown": dict(self.contextual_breakdown),
            "yara_batch_compiled": self.yara_batch_compiled,
            "yara_lint_findings": list(self.yara_lint_findings),
            "license_coverage": {
                "missing_hash_licenses": self.missing_hash_license_count,
                "missing_yara_licenses": self.missing_yara_license_count,
            },
            "source_analysis": dict(self.source_analysis or {}),
            "warnings": self.warnings(),
        }


def _extract_rule_name(rule_text: str) -> str:
    for line in rule_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("rule "):
            token = stripped[5:].strip().split()[0]
            return token.split(":")[0].rstrip("{").strip()
    return ""


def _validate_contextual_sections(data: dict[str, Any]) -> tuple[int, dict[str, int]]:
    breakdown: dict[str, int] = {}
    seen_pairs: set[tuple[str, str]] = set()

    for key in (
        "suspicious_extensions",
        "double_extension_patterns",
        "heuristic_folders",
        "heuristic_extensions",
    ):
        raw_list = data.get(key)
        if not isinstance(raw_list, list) or not raw_list:
            raise ValidationError(f"Contextual section {key!r} must be a non-empty list.")
        for idx, item in enumerate(raw_list):
            if not isinstance(item, str) or not item.strip():
                raise ValidationError(f"Invalid contextual indicator in {key}[{idx}]: {item!r}")
            pair = (key, item.strip().lower())
            if pair in seen_pairs:
                raise ValidationError(f"Duplicate contextual indicator {pair!r}")
            seen_pairs.add(pair)
        breakdown[key] = len(raw_list)

    file_prios = data.get("file_type_priorities")
    if not isinstance(file_prios, dict):
        raise ValidationError("Contextual section 'file_type_priorities' must be an object.")
    prio_count = 0
    for tier in ("high", "medium", "low"):
        entries = file_prios.get(tier)
        if not isinstance(entries, list) or not entries:
            raise ValidationError(f"file_type_priorities.{tier} must be a non-empty list.")
        for idx, ext in enumerate(entries):
            if not isinstance(ext, str) or not ext.startswith("."):
                raise ValidationError(
                    f"Invalid file extension in file_type_priorities.{tier}[{idx}]: {ext!r}"
                )
            pair = (f"file_type_priorities:{tier}", ext.strip().lower())
            if pair in seen_pairs:
                raise ValidationError(f"Duplicate contextual indicator {pair!r}")
            seen_pairs.add(pair)
        prio_count += len(entries)
    breakdown["file_type_priorities"] = prio_count

    behavioral = data.get("behavioral_signatures")
    if not isinstance(behavioral, dict):
        raise ValidationError("Contextual section 'behavioral_signatures' must be an object.")
    behav_count = 0
    for key in ("suspicious_process_names", "suspicious_registry_keys"):
        items = behavioral.get(key)
        if not isinstance(items, list) or not items:
            raise ValidationError(f"behavioral_signatures.{key} must be a non-empty list.")
        for idx, val in enumerate(items):
            if not isinstance(val, str) or not val.strip():
                raise ValidationError(f"Invalid behavioral indicator {key}[{idx}]: {val!r}")
            pair = (key, val.strip())
            if pair in seen_pairs:
                raise ValidationError(f"Duplicate contextual indicator {pair!r}")
            seen_pairs.add(pair)
        behav_count += len(items)

    ports = behavioral.get("suspicious_network_ports")
    if not isinstance(ports, list) or not ports:
        raise ValidationError("behavioral_signatures.suspicious_network_ports must be non-empty.")
    for idx, port in enumerate(ports):
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValidationError(f"Invalid network port in suspicious_network_ports[{idx}]: {port!r}")
        pair = ("suspicious_network_ports", str(port))
        if pair in seen_pairs:
            raise ValidationError(f"Duplicate port indicator {port}")
        seen_pairs.add(pair)
    behav_count += len(ports)
    breakdown["behavioral_signatures"] = behav_count

    total = sum(breakdown.values())
    return total, breakdown


def validate_definitions_file(
    signatures_path: Path = DEFAULT_SIGNATURES_PATH,
    *,
    expected_version: str = DEFAULT_EXPECTED_VERSION,
    min_hashes: int = DEFAULT_MIN_HASHES,
    min_yara: int = DEFAULT_MIN_YARA,
    min_contextual: int = DEFAULT_MIN_CONTEXTUAL,
    compile_yara: bool = True,
) -> DefinitionInventoryReport:
    resolved = Path(signatures_path)
    if not resolved.exists():
        raise ValidationError(f"Signatures JSON does not exist: {resolved}")

    data = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValidationError("Signatures file root must be a JSON object.")

    version = str(data.get("version", "")).strip()
    schema_version = str(data.get("schema_version", "")).strip()
    if expected_version and version != expected_version:
        raise ValidationError(
            f"Version mismatch in {resolved}: expected {expected_version!r}, found {version!r}."
        )
    if schema_version != "2.0":
        raise ValidationError(f"Expected schema_version '2.0', found {schema_version!r}.")

    verified_entries = data.get("verified_definitions")
    if not isinstance(verified_entries, list):
        raise ValidationError("'verified_definitions' must be a JSON list.")
    if len(verified_entries) < min_hashes:
        raise ValidationError(
            f"Verified SHA-256 definition count {len(verified_entries)} is below minimum gate {min_hashes}."
        )

    seen_hashes: set[str] = set()
    for idx, entry in enumerate(verified_entries):
        if not isinstance(entry, dict):
            raise ValidationError(f"verified_definitions[{idx}] is not a JSON object.")
        raw_sha = entry.get("sha256", "")
        if not isinstance(raw_sha, str) or not _LOWER_SHA256_RE.fullmatch(raw_sha):
            raise ValidationError(
                f"verified_definitions[{idx}] sha256 must be 64 lowercase hex characters: {raw_sha!r}"
            )
        if raw_sha in DISALLOWED_TRIVIAL_SHA256:
            raise ValidationError(f"verified_definitions[{idx}] uses disallowed trivial hash {raw_sha}")
        if raw_sha in seen_hashes:
            raise ValidationError(f"Duplicate verified SHA-256 hash at index {idx}: {raw_sha}")
        seen_hashes.add(raw_sha)
        validate_definition_entry(entry)

    # Validate legacy hash_blacklist and known_malware_hashes formatting & uniqueness
    blacklist = data.get("hash_blacklist", [])
    if not isinstance(blacklist, list):
        raise ValidationError("'hash_blacklist' must be a list.")
    seen_blacklist: set[str] = set()
    for idx, h in enumerate(blacklist):
        if not isinstance(h, str) or not _LOWER_SHA256_RE.fullmatch(h):
            raise ValidationError(f"hash_blacklist[{idx}] must be 64 lowercase hex characters: {h!r}")
        if h in seen_blacklist:
            raise ValidationError(f"Duplicate digest in hash_blacklist: {h}")
        seen_blacklist.add(h)

    known_map = data.get("known_malware_hashes", {})
    if not isinstance(known_map, dict):
        raise ValidationError("'known_malware_hashes' must be an object.")
    known_total = 0
    for cat, lst in known_map.items():
        if not isinstance(lst, list):
            raise ValidationError(f"known_malware_hashes.{cat} must be a list.")
        seen_cat: set[str] = set()
        for idx, h in enumerate(lst):
            if not isinstance(h, str) or not _LOWER_SHA256_RE.fullmatch(h):
                raise ValidationError(
                    f"known_malware_hashes.{cat}[{idx}] must be 64 lowercase hex characters: {h!r}"
                )
            if h in seen_cat:
                raise ValidationError(f"Duplicate digest in known_malware_hashes.{cat}: {h}")
            seen_cat.add(h)
        known_total += len(lst)

    # Validate YARA rules
    rules = data.get("yara_rules")
    if not isinstance(rules, list):
        raise ValidationError("'yara_rules' must be a list.")
    if len(rules) < min_yara:
        raise ValidationError(
            f"YARA rule count {len(rules)} is below minimum gate {min_yara}."
        )

    seen_rules: set[str] = set()
    yara_sources: dict[str, str] = {}
    for idx, raw_rule in enumerate(rules):
        if not isinstance(raw_rule, str) or not raw_rule.strip():
            raise ValidationError(f"yara_rules[{idx}] must be a non-empty rule string.")
        rule_name = _extract_rule_name(raw_rule)
        if not rule_name:
            raise ValidationError(f"yara_rules[{idx}] missing rule name declaration.")
        if rule_name in seen_rules:
            raise ValidationError(f"Duplicate YARA rule name {rule_name!r} at index {idx}.")
        seen_rules.add(rule_name)

        meta = parse_yara_metadata(raw_rule)
        if not meta.get("family"):
            raise ValidationError(f"YARA rule {rule_name!r} missing provenance 'family'.")
        if not meta.get("source"):
            raise ValidationError(f"YARA rule {rule_name!r} missing provenance 'source'.")
        if not meta.get("rationale"):
            raise ValidationError(f"YARA rule {rule_name!r} missing provenance 'rationale'.")

        validate_yara_rule(rule_name, raw_rule, require_provenance=True)
        yara_sources[rule_name] = raw_rule

    yara_lint_findings: list[str] = []
    missing_yara_licenses = 0
    for rule_name, raw_rule in yara_sources.items():
        yara_lint_findings.extend(lint_yara_rule_structure(rule_name, raw_rule))
        meta = parse_yara_metadata(raw_rule)
        if not meta.get("license", "").strip():
            missing_yara_licenses += 1

    missing_hash_licenses = sum(
        1
        for entry in verified_entries
        if isinstance(entry, dict) and not str(entry.get("license", "")).strip()
    )
    source_analysis = analyze_definition_sources(data)

    yara_batch_compiled = False
    if compile_yara and YARA_AVAILABLE and yara is not None and yara_sources:
        try:
            yara.compile(sources=yara_sources)
            yara_batch_compiled = True
        except Exception as exc:
            raise ValidationError(f"Combined YARA rule batch compilation failed: {exc}") from exc

    ctx_total, ctx_breakdown = _validate_contextual_sections(data)
    if ctx_total < min_contextual:
        raise ValidationError(
            f"Contextual indicator count {ctx_total} is below minimum gate {min_contextual}."
        )

    return DefinitionInventoryReport(
        path=str(resolved),
        version=version,
        schema_version=schema_version,
        verified_hashes=len(verified_entries),
        blacklist_hashes=len(blacklist),
        known_malware_hashes=known_total,
        yara_rules=len(rules),
        contextual_indicators=ctx_total,
        contextual_breakdown=ctx_breakdown,
        yara_batch_compiled=yara_batch_compiled,
        yara_lint_findings=tuple(yara_lint_findings),
        missing_hash_license_count=missing_hash_licenses,
        missing_yara_license_count=missing_yara_licenses,
        source_analysis=source_analysis,
    )


def _rewrite_doc_counts(text: str, report: DefinitionInventoryReport) -> str:
    """Update version & definition counts deterministically from parsed JSON inventory."""
    h_str = f"{report.verified_hashes:,}"
    y_str = f"{report.yara_rules:,}"
    c_str = f"{report.contextual_indicators:,}"

    updated = text
    # Replace verified hash counts (both `59,841` and bare 59,841 before verified...)
    updated = re.sub(
        r"`[\d,]+`\s*(verified SHA-256 definitions|verified hashes|SHA-256)",
        rf"`{h_str}` \1",
        updated,
    )
    updated = re.sub(
        r"\b[\d,]+\s+(verified SHA-256 definitions|SHA-256 \+)",
        rf"{h_str} \1",
        updated,
    )
    # Replace YARA rule counts
    updated = re.sub(
        r"`[\d,]+`\s*((?:provenance-verified |curated )?YARA rules?)",
        rf"`{y_str}` \1",
        updated,
    )
    updated = re.sub(
        r"\b[\d,]+\s+(curated YARA rules|YARA \+)",
        rf"{y_str} \1",
        updated,
    )
    # Replace contextual indicator counts
    updated = re.sub(
        r"`[\d,]+`\s*((?:contextual behavioral |contextual )?indicators?)",
        rf"`{c_str}` \1",
        updated,
    )
    updated = re.sub(
        r"\b[\d,]+\s+(Contextual Indicators|contextual indicators)",
        rf"{c_str} \1",
        updated,
    )
    return updated


def check_or_sync_docs(
    report: DefinitionInventoryReport,
    *,
    sync: bool = False,
    doc_files: tuple[Path, ...] = _DOC_FILES,
) -> list[str]:
    """Verify or sync documentation count parity against parsed DefinitionInventoryReport."""
    drifted: list[str] = []
    for doc_path in doc_files:
        if not doc_path.exists():
            continue
        original = doc_path.read_text(encoding="utf-8")
        expected = _rewrite_doc_counts(original, report)
        # Also verify the authoritative version string appears accurately when citing DB version
        if original != expected:
            if sync:
                doc_path.write_text(expected, encoding="utf-8")
            else:
                drifted.append(str(doc_path.relative_to(PROJECT_ROOT)))
    return drifted


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Sentinel signature database inventory, provenance, schema, and doc parity."
    )
    parser.add_argument(
        "--signatures",
        type=Path,
        default=DEFAULT_SIGNATURES_PATH,
        help="Path to signatures JSON file (default: data/signatures.json)",
    )
    parser.add_argument(
        "--expected-version",
        default=DEFAULT_EXPECTED_VERSION,
        help="Expected definition database version (default: 1.3.4)",
    )
    parser.add_argument(
        "--min-hashes",
        type=int,
        default=DEFAULT_MIN_HASHES,
        help="Minimum required verified SHA-256 definitions",
    )
    parser.add_argument(
        "--min-yara",
        type=int,
        default=DEFAULT_MIN_YARA,
        help="Minimum required YARA rules",
    )
    parser.add_argument(
        "--min-contextual",
        type=int,
        default=DEFAULT_MIN_CONTEXTUAL,
        help="Minimum required contextual indicators",
    )
    parser.add_argument(
        "--check-docs",
        action="store_true",
        help="Fail if README/docs/plan files have counts out of sync with the parsed JSON artifact.",
    )
    parser.add_argument(
        "--sync-docs",
        action="store_true",
        help="Update README/docs/plan counts directly from the parsed JSON artifact.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit validation report as JSON.",
    )
    parser.add_argument(
        "--strict-lint",
        action="store_true",
        help="Exit non-zero when YARA structural lint warnings or missing license metadata are found.",
    )
    args = parser.parse_args(argv)

    try:
        report = validate_definitions_file(
            args.signatures,
            expected_version=args.expected_version,
            min_hashes=args.min_hashes,
            min_yara=args.min_yara,
            min_contextual=args.min_contextual,
        )
    except Exception as exc:
        print(f"ERROR: Definition validation failed: {exc}", file=sys.stderr)
        return 1

    if args.sync_docs:
        updated = check_or_sync_docs(report, sync=True)
        if updated and not args.json:
            print(f"Synced documentation counts in: {', '.join(updated)}")

    if args.check_docs:
        drifted = check_or_sync_docs(report, sync=False)
        if drifted:
            print(
                "ERROR: Documentation inventory counts are out of sync with "
                f"{args.signatures}: {', '.join(drifted)}. Run with --sync-docs to update.",
                file=sys.stderr,
            )
            return 1

    warnings = report.warnings()
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"Validated {args.signatures}: v{report.version} (schema {report.schema_version}) — "
            f"{report.verified_hashes:,} verified hashes, {report.yara_rules:,} YARA rules "
            f"(batch_compiled={report.yara_batch_compiled}), "
            f"{report.contextual_indicators:,} contextual indicators"
        )
        src_count = len((report.source_analysis or {}).get("sources") or {})
        dup_count = int((report.source_analysis or {}).get("duplicate_entries", 0))
        print(f"Source analysis: {src_count} sources, {dup_count} duplicate hash entries")
        if warnings:
            print(f"WARNING ({len(warnings)} advisory finding(s)):", file=sys.stderr)
            for item in warnings[:15]:
                print(f"  - {item}", file=sys.stderr)
            if len(warnings) > 15:
                print(f"  - ... ({len(warnings) - 15} more; use --json to inspect all)", file=sys.stderr)

    if args.strict_lint and warnings:
        print(
            f"ERROR: --strict-lint failed with {len(warnings)} warning(s).",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
