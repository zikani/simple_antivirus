"""Persistent application settings."""

from __future__ import annotations

import json
import shutil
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

    @property
    def auto_quarantine(self) -> bool:
        return bool(self._data.get("auto_quarantine", True))

    @auto_quarantine.setter
    def auto_quarantine(self, value: bool) -> None:
        self._data["auto_quarantine"] = value
        self.save()

    @property
    def scan_large_files(self) -> bool:
        return bool(self._data.get("scan_large_files", False))

    @scan_large_files.setter
    def scan_large_files(self, value: bool) -> None:
        self._data["scan_large_files"] = value
        self.save()

    @property
    def notifications(self) -> bool:
        return bool(self._data.get("notifications", True))

    @notifications.setter
    def notifications(self, value: bool) -> None:
        self._data["notifications"] = value
        self.save()

    @property
    def scan_cache_enabled(self) -> bool:
        return bool(self._data.get("scan_cache_enabled", True))

    @scan_cache_enabled.setter
    def scan_cache_enabled(self, value: bool) -> None:
        self._data["scan_cache_enabled"] = value
        self.save()

    @property
    def local_diagnostics(self) -> bool:
        return bool(self._data.get("local_diagnostics", False))

    @local_diagnostics.setter
    def local_diagnostics(self, value: bool) -> None:
        self._data["local_diagnostics"] = value
        self.save()

    @property
    def max_file_size_mb(self) -> int:
        return int(self._data.get("max_file_size_mb", 100))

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
    def last_definition_update(self) -> str | None:
        return self._data.get("last_definition_update")

    def mark_definitions_updated(self) -> None:
        self._data["last_definition_update"] = datetime.now().isoformat()
        self.save()

    def get_module(self, key: str) -> bool:
        return bool(self._data.get("modules", {}).get(key, False))

    def set_module(self, key: str, enabled: bool) -> None:
        self._data.setdefault("modules", {})[key] = enabled
        self.save()

    def all_modules(self) -> dict[str, bool]:
        return dict(self._data.get("modules", {}))
