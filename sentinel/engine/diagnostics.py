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

from sentinel.version import __version__

if TYPE_CHECKING:
    from sentinel.engine.api import SentinelEngine

DIAGNOSTICS_SCHEMA_VERSION = "1.0.0"

_SECRET_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "passphrase",
    "private_key",
    "api_key",
    "authorization",
    "cookie",
    "hmac_key",
    "master_key",
    "signing_key",
)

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


def collect_support_diagnostics(
    engine: "SentinelEngine",
    *,
    settings_snapshot: Optional[Mapping[str, Any]] = None,
    quarantine_summary: Optional[Mapping[str, Any]] = None,
    timeline_limit: int = 25,
    include_windows_diagnostics: bool = False,
    redact: bool = True,
) -> dict[str, Any]:
    """Build a structured support diagnostics snapshot from live engine components."""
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
        cache_stats = {"entries": int(engine.cache.count())}
    except Exception:
        cache_stats = {"entries": 0}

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
        "protection_health": protection,
        "capabilities": caps,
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


def export_support_diagnostics(
    output_path: Path | str,
    engine: "SentinelEngine",
    *,
    settings_snapshot: Optional[Mapping[str, Any]] = None,
    quarantine_summary: Optional[Mapping[str, Any]] = None,
    timeline_limit: int = 25,
    include_windows_diagnostics: bool = False,
    redact: bool = True,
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
        redact=redact,
    )
    serialized = json.dumps(bundle, indent=2, sort_keys=False)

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
        "bytes_written": len(serialized.encode("utf-8")) + 1,
    }
