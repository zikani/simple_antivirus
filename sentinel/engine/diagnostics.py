"""Redacted support diagnostics bundle builder and atomic exporter.

Collects real engine, detector, definition, capability, protection health,
and incident timeline state while redacting secrets, tokens, private keys,
personal user directories, and sensitive content by default (`plan.md` §2.5).

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping, Optional

from sentinel.engine.intelligence.validator import (
    analyze_definition_sources,
    parse_yara_metadata,
)
from sentinel.version import __version__

if TYPE_CHECKING:
    from sentinel.engine.api import SentinelEngine

DIAGNOSTICS_SCHEMA_VERSION = "1.1.0"
DEFAULT_SIGNATURES_JSON = Path(__file__).resolve().parents[2] / "data" / "signatures.json"

_SECRET_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "passphrase",
    "private_key",
    "api_key",
    "x-api-key",
    "authorization",
    "cookie",
    "hmac_key",
    "master_key",
    "signing_key",
    "session_id",
    "credential",
    "jwt",
)

DEFAULT_MAX_DIAGNOSTICS_BYTES = 2 * 1024 * 1024

_CONTENT_KEY_SUBSTRINGS = (
    "content_base64",
    "raw_bytes",
    "payload_bytes",
    "prior_value_data",
    "value_data",
)

_RE_PEM_BLOCK = re.compile(
    r"-----BEGIN [^-]+-----.*?-----END [^-]+-----",
    re.DOTALL,
)
_RE_BEARER = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{6,}", re.IGNORECASE)
_RE_UNIX_HOME = re.compile(r"(/home/|/Users/)([^/\\:\s]+)")
_RE_WIN_HOME = re.compile(r"([A-Za-z]:\\\\?Users\\\\?)([^\\\\/:\s]+)", re.IGNORECASE)


def redact_path_string(value: str) -> str:
    """Mask personal user home segments in POSIX and Windows file paths."""
    if not value:
        return value
    out = str(value)
    try:
        home_str = str(Path.home())
        if home_str and len(home_str) > 3:
            out = out.replace(home_str, "<USER_HOME>")
    except Exception:
        pass
    out = _RE_UNIX_HOME.sub(r"\1<REDACTED>", out)
    out = _RE_WIN_HOME.sub(r"\1<REDACTED>", out)
    return out


def redact_text(value: str) -> str:
    """Redact PEM private keys, Bearer tokens, and personal home directory paths."""
    if not value:
        return value
    out = _RE_PEM_BLOCK.sub("<REDACTED_PEM_BLOCK>", str(value))
    out = _RE_BEARER.sub(r"\1<REDACTED_TOKEN>", out)
    out = redact_path_string(out)
    return out


def redact_value(obj: Any, *, key_hint: str = "") -> Any:
    """Recursively redact secrets, file contents, and personal paths from structured JSON data."""
    lowered = key_hint.strip().lower()
    if any(tok in lowered for tok in _SECRET_KEY_SUBSTRINGS):
        if obj in (None, "", False):
            return obj
        return "<REDACTED_SECRET>"
    if lowered in ("content", "data") or any(tok in lowered for tok in _CONTENT_KEY_SUBSTRINGS):
        if obj in (None, "", b""):
            return obj
        return "<REDACTED_CONTENT>"

    if isinstance(obj, Path):
        return redact_path_string(str(obj))
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, Mapping):
        return {
            str(k): redact_value(v, key_hint=str(k))
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [redact_value(item, key_hint=key_hint) for item in obj]
    return obj


def collect_definition_freshness_report(
    signatures_path: Optional[Path | str] = None,
    *,
    def_health: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Summarize definition source counts, overlap, freshness age, and license coverage."""
    sig_path = Path(signatures_path) if signatures_path is not None else DEFAULT_SIGNATURES_JSON
    report: dict[str, Any] = {
        "signatures_path": redact_path_string(str(sig_path)),
        "source_file_present": sig_path.is_file(),
        "total_entries": 0,
        "unique_entries": 0,
        "duplicate_entries": 0,
        "rejected_entries": 0,
        "license_present_entries": 0,
        "license_missing_entries": 0,
        "license_coverage_pct": 0.0,
        "yara_rules": 0,
        "yara_license_present": 0,
        "yara_license_missing": 0,
        "sources": {},
    }
    if def_health:
        report["store_version"] = str(def_health.get("current_version", ""))
        report["store_stale"] = bool(def_health.get("stale", False))
        report["store_hash_count"] = int(def_health.get("hash_count", 0))
        report["store_yara_count"] = int(def_health.get("yara_count", 0))
        report["store_last_updated"] = str(def_health.get("last_updated", ""))

    if not sig_path.is_file():
        return report

    try:
        raw = json.loads(sig_path.read_text(encoding="utf-8"))
    except Exception as exc:
        report["error"] = redact_text(str(exc))
        return report

    analysis = analyze_definition_sources(raw)
    total = int(analysis.get("total_entries", 0))
    sources = analysis.get("sources", {})
    lic_present = sum(int(bucket.get("has_license", 0)) for bucket in sources.values())
    lic_missing = max(0, total - lic_present)

    yara_rules = raw.get("yara_rules", []) or []
    yara_lic_present = 0
    for rule_text in yara_rules:
        if isinstance(rule_text, str) and parse_yara_metadata(rule_text).get("license", "").strip():
            yara_lic_present += 1
    yara_total = len(yara_rules)

    report.update(
        {
            "version": str(raw.get("version", "")),
            "schema_version": str(raw.get("schema_version", "")),
            "total_entries": total,
            "unique_entries": int(analysis.get("unique_entries", 0)),
            "duplicate_entries": int(analysis.get("duplicate_entries", 0)),
            "rejected_entries": int(analysis.get("rejected_entries", 0)),
            "license_present_entries": lic_present,
            "license_missing_entries": lic_missing,
            "license_coverage_pct": round((lic_present / total) * 100.0, 2) if total > 0 else 0.0,
            "yara_rules": yara_total,
            "yara_license_present": yara_lic_present,
            "yara_license_missing": max(0, yara_total - yara_lic_present),
            "sources": sources,
        }
    )
    return report


def collect_support_diagnostics(
    engine: "SentinelEngine",
    *,
    settings_snapshot: Optional[Mapping[str, Any]] = None,
    quarantine_summary: Optional[Mapping[str, Any]] = None,
    timeline_limit: int = 25,
    include_windows_diagnostics: bool = False,
    signatures_path: Optional[Path | str] = None,
    redact: bool = True,
) -> dict[str, Any]:
    """Build a structured support diagnostics snapshot from live engine components."""
    from sentinel.engine.integrations.windows_service import NativeComponentManager

    def_health = engine.get_definition_health()
    det_health = [d.to_dict() for d in engine.get_detector_health()]
    caps = engine.get_capabilities(include_windows_diagnostics=include_windows_diagnostics)
    protection = engine.get_unified_protection_status(
        include_windows_diagnostics=include_windows_diagnostics
    ).to_dict()
    self_defense = engine.get_self_defense_status()
    timeline = engine.get_incident_timeline(limit=max(1, min(200, int(timeline_limit))))
    cache_stats: dict[str, Any] = {}
    try:
        cache_stats = dict(engine.get_cache_stats())
    except Exception:
        try:
            cache_stats = {"entries": int(engine.cache.count())}
        except Exception:
            cache_stats = {"entries": 0}
    if "journal_mode" not in cache_stats:
        cache_stats["journal_mode"] = str(getattr(engine.cache, "journal_mode", "unknown"))

    def_sources = collect_definition_freshness_report(
        signatures_path=signatures_path,
        def_health=def_health,
    )
    try:
        surface_policy = NativeComponentManager().query_surface_status()
    except Exception:
        surface_policy = {
            "enabled_surfaces": 0,
            "active_surfaces": [],
            "kill_switch_active": False,
            "active_mode": "telemetry_only",
            "driver_connected": False,
            "ipc_connected": False,
            "implementation_status": "implemented_not_validated",
        }
    backpressure = protection.get("pipeline_backpressure")
    if backpressure is None:
        backpressure = {"status": "idle", "queue_depth": 0, "dropped_events": 0}

    payload: dict[str, Any] = {
        "schema_version": DIAGNOSTICS_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "redacted": bool(redact),
        "app_version": __version__,
        "runtime": {
            "platform": sys.platform,
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "engine": {
            "engine_version": engine.config.engine_version,
            "definition_health": def_health,
            "detectors": det_health,
            "scan_cache": cache_stats,
            "registry_policy": engine.registry_policy_engine.stats(),
        },
        "definition_sources": def_sources,
        "kernel_surface_policy": surface_policy,
        "pipeline_backpressure": backpressure,
        "protection_health": protection,
        "capabilities": caps,
        "fail_safe_matrix": _load_fail_safe_matrix(),
        "supported_platform_matrix": _load_platform_matrix(),
        "self_defense": self_defense,
        "incident_timeline": timeline,
    }
    if settings_snapshot is not None:
        payload["settings"] = dict(settings_snapshot)
    if quarantine_summary is not None:
        payload["quarantine"] = dict(quarantine_summary)

    if redact:
        return redact_value(payload)
    return payload


def _load_fail_safe_matrix() -> list[dict[str, Any]]:
    try:
        from sentinel.engine.integrations.policy_lifecycle import get_fail_safe_behavior_matrix

        return get_fail_safe_behavior_matrix()
    except Exception:
        return []


def _load_platform_matrix() -> list[dict[str, Any]]:
    try:
        from sentinel.engine.integrations.policy_lifecycle import get_supported_platform_matrix

        return get_supported_platform_matrix()
    except Exception:
        return []


def export_support_diagnostics(
    output_path: Path | str,
    engine: "SentinelEngine",
    *,
    settings_snapshot: Optional[Mapping[str, Any]] = None,
    quarantine_summary: Optional[Mapping[str, Any]] = None,
    timeline_limit: int = 25,
    include_windows_diagnostics: bool = False,
    signatures_path: Optional[Path | str] = None,
    redact: bool = True,
    max_bundle_bytes: int = DEFAULT_MAX_DIAGNOSTICS_BYTES,
) -> dict[str, Any]:
    """Collect and atomically write support diagnostics JSON with restrictive permissions."""
    dest = Path(output_path)
    if dest.is_symlink():
        raise OSError(f"Refusing to write diagnostics to symlink: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)

    bundle = collect_support_diagnostics(
        engine,
        settings_snapshot=settings_snapshot,
        quarantine_summary=quarantine_summary,
        timeline_limit=timeline_limit,
        include_windows_diagnostics=include_windows_diagnostics,
        signatures_path=signatures_path,
        redact=redact,
    )
    serialized = json.dumps(bundle, indent=2, sort_keys=False)
    encoded_len = len(serialized.encode("utf-8")) + 1
    if max_bundle_bytes > 0 and encoded_len > max_bundle_bytes:
        # Bound retention deterministically by trimming incident timeline events.
        trimmed = dict(bundle)
        tl = trimmed.get("incident_timeline")
        if isinstance(tl, dict) and isinstance(tl.get("events"), list):
            trimmed["incident_timeline"] = {**tl, "events": [], "truncated_for_size": True}
        elif isinstance(tl, list):
            trimmed["incident_timeline"] = []
        trimmed["truncated_for_size"] = True
        serialized = json.dumps(trimmed, indent=2, sort_keys=False)
        encoded_len = len(serialized.encode("utf-8")) + 1

    fd, tmp_name = tempfile.mkstemp(prefix=".sentinel_diag_", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.write("\n")
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "output_path": str(dest),
        "schema_version": DIAGNOSTICS_SCHEMA_VERSION,
        "redacted": bool(redact),
        "bytes_written": encoded_len,
    }
