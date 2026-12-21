"""Persistent application settings."""

from __future__ import annotations

import json
import os
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any

from sentinel.utils.paths import config_path, default_config_path


class SettingsStore:
    def __init__(self):
        self._data: dict[str, Any] = {}
        self._admin_policy: dict[str, Any] = {}
        self._locked_settings: dict[str, Any] = {}
        self._admin_policy_path: Path | None = None
        self.load()

    def _resolve_admin_policy_path(self) -> Path:
        env_path = os.environ.get("SENTINEL_ADMIN_POLICY_PATH", "").strip()
        if env_path:
            return Path(env_path)
        return config_path().parent / "admin_policy.json"

    def _load_admin_policy(self) -> None:
        policy_path = self._resolve_admin_policy_path()
        self._admin_policy_path = policy_path if policy_path.is_file() else None
        self._admin_policy = {}
        self._locked_settings = {}
        if not policy_path.is_file() or policy_path.is_symlink():
            return
        try:
            with open(policy_path, encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                self._admin_policy = raw
                locked = raw.get("locked_settings", {})
                if isinstance(locked, dict):
                    self._locked_settings = dict(locked)
        except (OSError, ValueError):
            self._admin_policy = {}
            self._locked_settings = {}

    def is_locked(self, key: str) -> bool:
        return key in self._locked_settings

    def locked_keys(self) -> dict[str, Any]:
        return dict(self._locked_settings)

    def policy_lock_info(self) -> dict[str, Any]:
        return {
            "has_locks": bool(self._locked_settings),
            "locked_count": len(self._locked_settings),
            "locked_keys": sorted(self._locked_settings.keys()),
            "administrator": str(self._admin_policy.get("administrator") or "Local Administrator Policy"),
            "policy_version": str(self._admin_policy.get("policy_version") or "1.0"),
            "policy_path": str(self._admin_policy_path) if self._admin_policy_path else None,
        }

    def _get(self, key: str, default: Any = None) -> Any:
        if key in self._locked_settings:
            return self._locked_settings[key]
        return self._data.get(key, default)

    def load(self) -> None:
        path = config_path()
        if not path.exists():
            self._data = self._load_defaults()
            self.save()
        else:
            with open(path, encoding="utf-8") as f:
                self._data = json.load(f)
            defaults = self._load_defaults()
            for key, value in defaults.items():
                if key not in self._data:
                    self._data[key] = deepcopy(value)
        self._load_admin_policy()

    def save(self) -> None:
        path = config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self._data, f, indent=2)

    def _load_defaults(self) -> dict[str, Any]:
        src = default_config_path()
        with open(src, encoding="utf-8") as f:
            return json.load(f)

    def reset_defaults(self) -> None:
        """Reset user-mutable settings to defaults while preserving administrator locks."""
        self._data = self._load_defaults()
        self._load_admin_policy()
        self.save()

    def export_to(self, target_path: Path) -> None:
        """Export current effective settings JSON (with sensitive paths intact locally) to a file."""
        target_path.parent.mkdir(parents=True, exist_ok=True)
        payload = deepcopy(self._data)
        payload.update(deepcopy(self._locked_settings))
        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    def import_from(self, source_path: Path) -> None:
        """Import settings JSON from a file, merging missing defaults while respecting admin locks."""
        with open(source_path, encoding="utf-8") as f:
            imported = json.load(f)
        if not isinstance(imported, dict):
            raise ValueError("Settings file must contain a JSON object.")
        defaults = self._load_defaults()
        merged = deepcopy(defaults)
        for key, value in imported.items():
            if self.is_locked(key):
                continue
            if key == "modules" and isinstance(value, dict):
                merged.setdefault("modules", {}).update(value)
            else:
                merged[key] = value
        self._data = merged
        self.save()

    # ---- General & Protection Settings ------------------------------------

    @property
    def auto_quarantine(self) -> bool:
        return bool(self._get("auto_quarantine", True))

    @auto_quarantine.setter
    def auto_quarantine(self, value: bool) -> None:
        if self.is_locked("auto_quarantine"):
            return
        self._data["auto_quarantine"] = bool(value)
        self.save()

    @property
    def quarantine_retention_days(self) -> int:
        return max(1, min(365, int(self._get("quarantine_retention_days", 30))))

    @quarantine_retention_days.setter
    def quarantine_retention_days(self, value: int) -> None:
        if self.is_locked("quarantine_retention_days"):
            return
        self._data["quarantine_retention_days"] = max(1, min(365, int(value)))
        self.save()

    @property
    def notifications(self) -> bool:
        return bool(self._get("notifications", True))

    @notifications.setter
    def notifications(self, value: bool) -> None:
        if self.is_locked("notifications"):
            return
        self._data["notifications"] = bool(value)
        self.save()

    @property
    def start_minimized(self) -> bool:
        return bool(self._get("start_minimized", False))

    @start_minimized.setter
    def start_minimized(self, value: bool) -> None:
        if self.is_locked("start_minimized"):
            return
        self._data["start_minimized"] = bool(value)
        self.save()

    @property
    def minimize_to_tray(self) -> bool:
        return bool(self._get("minimize_to_tray", True))

    @minimize_to_tray.setter
    def minimize_to_tray(self, value: bool) -> None:
        if self.is_locked("minimize_to_tray"):
            return
        self._data["minimize_to_tray"] = bool(value)
        self.save()

    @property
    def realtime_on_startup(self) -> bool:
        return bool(self._get("realtime_on_startup", True))

    @realtime_on_startup.setter
    def realtime_on_startup(self, value: bool) -> None:
        if self.is_locked("realtime_on_startup"):
            return
        self._data["realtime_on_startup"] = bool(value)
        self.save()

    # ---- Scanning Settings ------------------------------------------------

    @property
    def scan_large_files(self) -> bool:
        return bool(self._get("scan_large_files", False))

    @scan_large_files.setter
    def scan_large_files(self, value: bool) -> None:
        if self.is_locked("scan_large_files"):
            return
        self._data["scan_large_files"] = bool(value)
        self.save()

    @property
    def max_file_size_mb(self) -> int:
        return max(1, int(self._get("max_file_size_mb", 100)))

    @max_file_size_mb.setter
    def max_file_size_mb(self, value: int) -> None:
        if self.is_locked("max_file_size_mb"):
            return
        self._data["max_file_size_mb"] = max(1, int(value))
        self.save()

    @property
    def heuristic_sensitivity(self) -> str:
        val = str(self._get("heuristic_sensitivity", "medium")).lower()
        return val if val in ("low", "medium", "high") else "medium"

    @heuristic_sensitivity.setter
    def heuristic_sensitivity(self, value: str) -> None:
        if self.is_locked("heuristic_sensitivity"):
            return
        val = str(value).lower()
        self._data["heuristic_sensitivity"] = val if val in ("low", "medium", "high") else "medium"
        self.save()

    @property
    def yara_enabled(self) -> bool:
        return bool(self._get("yara_enabled", True))

    @yara_enabled.setter
    def yara_enabled(self, value: bool) -> None:
        if self.is_locked("yara_enabled"):
            return
        self._data["yara_enabled"] = bool(value)
        self.save()

    @property
    def behavioral_enabled(self) -> bool:
        return bool(self._get("behavioral_enabled", True))

    @behavioral_enabled.setter
    def behavioral_enabled(self, value: bool) -> None:
        if self.is_locked("behavioral_enabled"):
            return
        self._data["behavioral_enabled"] = bool(value)
        self.save()

    @property
    def scan_cache_enabled(self) -> bool:
        return bool(self._get("scan_cache_enabled", True))

    @scan_cache_enabled.setter
    def scan_cache_enabled(self, value: bool) -> None:
        if self.is_locked("scan_cache_enabled"):
            return
        self._data["scan_cache_enabled"] = bool(value)
        self.save()

    @property
    def onnx_ml_enabled(self) -> bool:
        return bool(self._get("onnx_ml_enabled", True))

    @onnx_ml_enabled.setter
    def onnx_ml_enabled(self, value: bool) -> None:
        if self.is_locked("onnx_ml_enabled"):
            return
        self._data["onnx_ml_enabled"] = bool(value)
        self.save()

    @property
    def authenticode_strict(self) -> bool:
        return bool(self._get("authenticode_strict", True))

    @authenticode_strict.setter
    def authenticode_strict(self, value: bool) -> None:
        if self.is_locked("authenticode_strict"):
            return
        self._data["authenticode_strict"] = bool(value)
        self.save()

    @property
    def clamd_compat_enabled(self) -> bool:
        return bool(self._get("clamd_compat_enabled", False))

    @clamd_compat_enabled.setter
    def clamd_compat_enabled(self, value: bool) -> None:
        if self.is_locked("clamd_compat_enabled"):
            return
        self._data["clamd_compat_enabled"] = bool(value)
        self.save()

    @property
    def kernel_enforcement_optin(self) -> bool:
        return bool(self._get("kernel_enforcement_optin", False))

    @kernel_enforcement_optin.setter
    def kernel_enforcement_optin(self, value: bool) -> None:
        if self.is_locked("kernel_enforcement_optin"):
            return
        self._data["kernel_enforcement_optin"] = bool(value)
        self.save()

    @property
    def local_diagnostics(self) -> bool:
        return bool(self._get("local_diagnostics", False))

    @local_diagnostics.setter
    def local_diagnostics(self, value: bool) -> None:
        if self.is_locked("local_diagnostics"):
            return
        self._data["local_diagnostics"] = bool(value)
        self.save()

    @property
    def excluded_folders(self) -> list[str]:
        return list(self._get("excluded_folders", []))

    def add_excluded_folder(self, folder: str) -> None:
        folder = str(Path(folder).resolve())
        if folder not in self._data.setdefault("excluded_folders", []):
            self._data["excluded_folders"].append(folder)
            self.save()

    def remove_excluded_folder(self, folder: str) -> None:
        folders = self._data.setdefault("excluded_folders", [])
        if folder in folders:
            folders.remove(folder)
            self.save()

    @property
    def excluded_extensions(self) -> list[str]:
        return list(self._data.get("excluded_extensions", []))

    @excluded_extensions.setter
    def excluded_extensions(self, exts: list[str]) -> None:
        cleaned = []
        for ext in exts:
            e = ext.strip().lower()
            if not e:
                continue
            if not e.startswith("."):
                e = f".{e}"
            if e not in cleaned:
                cleaned.append(e)
        self._data["excluded_extensions"] = cleaned
        self.save()

    @property
    def last_definition_update(self) -> str | None:
        return self._data.get("last_definition_update")

    def mark_definitions_updated(self) -> None:
        self._data["last_definition_update"] = datetime.now().isoformat()
        self.save()

    @property
    def definition_update_url(self) -> str:
        return str(self._data.get("definition_update_url", "") or "").strip()

    @definition_update_url.setter
    def definition_update_url(self, value: str) -> None:
        self._data["definition_update_url"] = str(value or "").strip()
        self.save()

    @property
    def definition_public_key_path(self) -> str:
        return str(self._data.get("definition_public_key_path", "") or "").strip()

    @definition_public_key_path.setter
    def definition_public_key_path(self, value: str) -> None:
        self._data["definition_public_key_path"] = str(value or "").strip()
        self.save()

    def get_module(self, key: str) -> bool:
        return bool(self._data.get("modules", {}).get(key, False))

    def set_module(self, key: str, enabled: bool) -> None:
        self._data.setdefault("modules", {})[key] = bool(enabled)
        self.save()

    def all_modules(self) -> dict[str, bool]:
        return dict(self._data.get("modules", {}))
