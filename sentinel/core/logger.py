"""Activity logging service."""

from __future__ import annotations

from datetime import datetime
from typing import Callable, Optional

from sentinel.core.database import Database
from sentinel.core.models import LogEntry


class ActivityLogger:
    def __init__(self, db: Database):
        self.db = db
        self._callbacks: list[Callable[[LogEntry], None]] = []

    def add_callback(self, callback: Callable[[LogEntry], None]) -> None:
        self._callbacks.append(callback)

    def remove_callback(self, callback: Callable[[LogEntry], None]) -> None:
        if callback in self._callbacks:
            self._callbacks.remove(callback)

    def log(self, tag: str, message: str, time_str: Optional[str] = None) -> LogEntry:
        if time_str is None:
            time_str = datetime.now().strftime("%H:%M")
        
        entry = self.db.add_log(time_str, tag, message)
        
        for callback in self._callbacks:
            try:
                callback(entry)
            except Exception:
                pass
        
        return entry

    def get_recent_logs(self, limit: int = 50) -> list[LogEntry]:
        return self.db.get_logs(limit)

    def log_scan_started(self, scan_type: str) -> LogEntry:
        return self.log("INFO", f"{scan_type.capitalize()} scan started")

    def log_scan_completed(self, scan_type: str, files_checked: int, threats_found: int) -> LogEntry:
        msg = f"{scan_type.capitalize()} scan completed — {files_checked:,} files checked"
        if threats_found > 0:
            msg += f", {threats_found} threat(s) found"
        else:
            msg += " — no threats found"
        return self.log("OK", msg)

    def log_threat_found(self, threat_path: str, threat_type: str) -> LogEntry:
        return self.log("WARN", f"Threat detected: {threat_type} in {threat_path}")

    def log_threat_quarantined(self, filename: str) -> LogEntry:
        return self.log("OK", f"Quarantined {filename}")

    def log_threat_restored(self, filename: str) -> LogEntry:
        return self.log("INFO", f"Restored {filename} from quarantine")

    def log_definitions_updated(self, version: str) -> LogEntry:
        return self.log("INFO", f"Virus definitions updated to build {version}")

    def log_module_toggled(self, module_name: str, enabled: bool) -> LogEntry:
        state = "enabled" if enabled else "disabled"
        return self.log("INFO", f"{module_name} {state}")
