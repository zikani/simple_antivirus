"""Protection module state management."""

from __future__ import annotations

from typing import Callable

from sentinel.core.constants import MODULE_DEFINITIONS
from sentinel.core.settings import SettingsStore


class ModuleManager:
    def __init__(self, settings: SettingsStore):
        self.settings = settings
        self._callbacks: list[Callable[[str, bool], None]] = []

    def add_callback(self, callback: Callable[[str, bool], None]) -> None:
        self._callbacks.append(callback)

    def remove_callback(self, callback: Callable[[str, bool], None]) -> None:
        if callback in self._callbacks:
            self._callbacks.remove(callback)

    def get_module_state(self, key: str) -> bool:
        return self.settings.get_module(key)

    def set_module_state(self, key: str, enabled: bool) -> None:
        self.settings.set_module(key, enabled)
        for callback in self._callbacks:
            try:
                callback(key, enabled)
            except Exception:
                pass

    def get_all_modules(self) -> dict[str, bool]:
        return self.settings.all_modules()

    def get_module_definitions(self) -> list[tuple]:
        return MODULE_DEFINITIONS

    def is_module_premium(self, key: str) -> bool:
        for module_key, _, _, _, premium in MODULE_DEFINITIONS:
            if module_key == key:
                return premium
        return False

    def get_module_display_name(self, key: str) -> str:
        for module_key, name, _, _, _ in MODULE_DEFINITIONS:
            if module_key == key:
                return name
        return key.replace("_", " ").title()

    def get_module_icon(self, key: str) -> str:
        # Return icon name mapping for use with generated icons
        icon_mapping = {
            "file_shield": "file_shield",
            "web_shield": "web_shield",
            "email_guard": "email_guard",
            "firewall": "firewall",
            "ransomware_shield": "shield_alert",
            "behavior_shield": "behavior_shield",
        }
        return icon_mapping.get(key, "shield_check")

    def get_module_description(self, key: str) -> str:
        for module_key, _, desc, _, _ in MODULE_DEFINITIONS:
            if module_key == key:
                return desc
        return ""

    def get_active_count(self) -> int:
        return sum(1 for state in self.get_all_modules().values() if state)

    def get_total_count(self) -> int:
        return len(MODULE_DEFINITIONS)
