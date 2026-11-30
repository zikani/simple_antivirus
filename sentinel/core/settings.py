"""Persistent application settings."""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any

from sentinel.utils.paths import config_path, default_config_path


class SettingsStore:
    def __init__(self):
        self._data: dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        path = config_path()
        if not path.exists():
            self._data = self._load_defaults()
            self.save()
            return
        with open(path, encoding="utf-8") as f:
            self._data = json.load(f)
        defaults = self._load_defaults()
        for key, value in defaults.items():
            if key not in self._data:
                self._data[key] = deepcopy(value)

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
        """Reset all settings to defaults while preserving nothing stale."""
        self._data = self._load_defaults()
        self.save()

    def export_to(self, target_path: Path) -> None:
        """Export current settings JSON to a file."""
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(self._data, f, indent=2)

    def import_from(self, source_path: Path) -> None:
        """Import settings JSON from a file, merging missing defaults."""
        with open(source_path, encoding="utf-8") as f:
            imported = json.load(f)
        if not isinstance(imported, dict):
            raise ValueError("Settings file must contain a JSON object.")
        defaults = self._load_defaults()
        merged = deepcopy(defaults)
        for key, value in imported.items():
            if key == "modules" and isinstance(value, dict):
                merged.setdefault("modules", {}).update(value)
            else:
                merged[key] = value
        self._data = merged
        self.save()

    # ---- General Settings ------------------------------------------------

    @property
    def auto_quarantine(self) -> bool:
        return bool(self._data.get("auto_quarantine", True))

    @auto_quarantine.setter
    def auto_quarantine(self, value: bool) -> None:
        self._data["auto_quarantine"] = bool(value)
        self.save()

    @property
    def notifications(self) -> bool:
        return bool(self._data.get("notifications", True))

    @notifications.setter
    def notifications(self, value: bool) -> None:
        self._data["notifications"] = bool(value)
        self.save()

    @property
    def start_minimized(self) -> bool:
        return bool(self._data.get("start_minimized", False))

    @start_minimized.setter
    def start_minimized(self, value: bool) -> None:
        self._data["start_minimized"] = bool(value)
        self.save()

    @property
    def minimize_to_tray(self) -> bool:
        return bool(self._data.get("minimize_to_tray", True))

    @minimize_to_tray.setter
    def minimize_to_tray(self, value: bool) -> None:
        self._data["minimize_to_tray"] = bool(value)
        self.save()

    @property
    def realtime_on_startup(self) -> bool:
        return bool(self._data.get("realtime_on_startup", True))

    @realtime_on_startup.setter
    def realtime_on_startup(self, value: bool) -> None:
        self._data["realtime_on_startup"] = bool(value)
        self.save()

    # ---- Advanced Settings -----------------------------------------------

    @property
    def scan_large_files(self) -> bool:
        return bool(self._data.get("scan_large_files", False))

    @scan_large_files.setter
    def scan_large_files(self, value: bool) -> None:
        self._data["scan_large_files"] = bool(value)
        self.save()

    @property
    def max_file_size_mb(self) -> int:
        return max(1, int(self._data.get("max_file_size_mb", 100)))

    @max_file_size_mb.setter
    def max_file_size_mb(self, value: int) -> None:
        self._data["max_file_size_mb"] = max(1, int(value))
        self.save()

    @property
    def heuristic_sensitivity(self) -> str:
        val = str(self._data.get("heuristic_sensitivity", "medium")).lower()
        return val if val in ("low", "medium", "high") else "medium"

    @heuristic_sensitivity.setter
    def heuristic_sensitivity(self, value: str) -> None:
        val = str(value).lower()
        self._data["heuristic_sensitivity"] = val if val in ("low", "medium", "high") else "medium"
        self.save()

    @property
    def yara_enabled(self) -> bool:
        return bool(self._data.get("yara_enabled", True))

    @yara_enabled.setter
    def yara_enabled(self, value: bool) -> None:
        self._data["yara_enabled"] = bool(value)
        self.save()

    @property
    def behavioral_enabled(self) -> bool:
        return bool(self._data.get("behavioral_enabled", True))

    @behavioral_enabled.setter
    def behavioral_enabled(self, value: bool) -> None:
        self._data["behavioral_enabled"] = bool(value)
        self.save()

    @property
    def scan_cache_enabled(self) -> bool:
        return bool(self._data.get("scan_cache_enabled", True))

    @scan_cache_enabled.setter
    def scan_cache_enabled(self, value: bool) -> None:
        self._data["scan_cache_enabled"] = bool(value)
        self.save()

    @property
    def local_diagnostics(self) -> bool:
        return bool(self._data.get("local_diagnostics", False))

    @local_diagnostics.setter
    def local_diagnostics(self, value: bool) -> None:
        self._data["local_diagnostics"] = bool(value)
        self.save()

    @property
    def excluded_folders(self) -> list[str]:
        return list(self._data.get("excluded_folders", []))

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
