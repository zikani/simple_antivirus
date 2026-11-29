"""Real-time protection using file system monitoring."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QObject, pyqtSignal
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from watchdog.observers import Observer

from sentinel.core.logger import ActivityLogger
from sentinel.core.models import ThreatItem, ThreatType
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.settings import SettingsStore
from sentinel.core.signatures import SignatureChecker, SignatureDB
from sentinel.utils.paths import quarantine_dir


class RealTimeEventHandler(FileSystemEventHandler):
    """Handler for file system events in real-time protection."""
    
    def __init__(self, protection_engine: "RealTimeProtection"):
        super().__init__()
        self.protection = protection_engine
    
    def on_created(self, event: FileSystemEvent) -> None:
        """Handle file creation events."""
        if not event.is_directory:
            self.protection._handle_file_event(Path(event.src_path), "created")
    
    def on_modified(self, event: FileSystemEvent) -> None:
        """Handle file modification events."""
        if not event.is_directory:
            self.protection._handle_file_event(Path(event.src_path), "modified")
    
    def on_moved(self, event: FileSystemEvent) -> None:
        """Handle file move/rename events."""
        if not event.is_directory:
            self.protection._handle_file_event(Path(event.dest_path), "moved")


class RealTimeProtection(QObject):
    """Real-time protection engine using file system monitoring."""
    
    threat_detected = pyqtSignal(ThreatItem)
    protection_status_changed = pyqtSignal(bool)  # enabled/disabled
    
    def __init__(
        self,
        settings: Optional[SettingsStore] = None,
        logger: Optional[ActivityLogger] = None,
        quarantine: Optional[QuarantineManager] = None,
    ):
        super().__init__()
        self.settings = settings or SettingsStore()
        self.logger = logger or ActivityLogger(None)
        self.quarantine = quarantine or QuarantineManager(None)
        
        self.signature_db = SignatureDB()
        self.signature_checker = SignatureChecker(self.signature_db)
        
        self._enabled = False
        self._observer = Observer()
        self._event_handler = RealTimeEventHandler(self)
        self._watched_paths: set[Path] = set()
        self._lock = threading.Lock()
        self._scanned_files: set = set()  # Track recently scanned files to avoid duplicates
    
    def enable(self) -> bool:
        """Enable real-time protection."""
        if self._enabled:
            return True
        
        try:
            import tempfile
            if self._observer is None or not self._observer.is_alive():
                self._observer = Observer()
            self._observer.start()
            
            user_profile = Path.home()
            watch_dirs = [
                user_profile / "Downloads",
                user_profile / "Desktop",
                user_profile / "Documents",
                user_profile / "AppData" / "Local" / "Temp",
            ]
            tmp_dir = Path(tempfile.gettempdir())
            if str(tmp_dir) != "/tmp":
                watch_dirs.append(tmp_dir)
            
            for watch_dir in watch_dirs:
                if watch_dir.exists():
                    self._watch_directory(watch_dir)
            
            self._enabled = True
            self.protection_status_changed.emit(True)
            return True
            
        except Exception:
            try:
                self._observer.stop()
            except Exception:
                pass
            return False
    
    def disable(self) -> bool:
        """Disable real-time protection."""
        if not self._enabled:
            return True
        
        try:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._watched_paths.clear()
            self._enabled = False
            self.protection_status_changed.emit(False)
            return True
        except Exception:
            self._enabled = False
            return False
    
    def is_enabled(self) -> bool:
        """Check if real-time protection is enabled."""
        return self._enabled
    
    def _watch_directory(self, path: Path) -> bool:
        """Watch a directory for file system events."""
        try:
            if path not in self._watched_paths:
                self._observer.schedule(self._event_handler, str(path), recursive=True)
                self._watched_paths.add(path)
                return True
        except Exception:
            pass
        return False
    
    def _unwatch_directory(self, path: Path) -> bool:
        """Stop watching a directory."""
        try:
            if path in self._watched_paths:
                # Watchdog doesn't have a direct unschedule by path, 
                # so we'd need to track the watch objects
                self._watched_paths.discard(path)
                return True
        except Exception:
            pass
        return False
    
    def add_watch_path(self, path: Path) -> bool:
        """Add a directory to watch."""
        if not self._enabled:
            return False
        
        if path.exists() and path.is_dir():
            return self._watch_directory(path)
        return False
    
    def remove_watch_path(self, path: Path) -> bool:
        """Remove a directory from watching."""
        return self._unwatch_directory(path)
    
    def get_watched_paths(self) -> list[Path]:
        """Get list of currently watched paths."""
        return list(self._watched_paths)
    
    def _handle_file_event(self, file_path: Path, event_type: str) -> None:
        """Handle a file system event."""
        with self._lock:
            # Skip quarantine directory
            try:
                if quarantine_dir() in file_path.parents:
                    return
            except Exception:
                return
            
            # Skip if recently scanned (avoid duplicate scans)
            try:
                file_key = (str(file_path), file_path.stat().st_mtime)
            except OSError:
                return
            if file_key in self._scanned_files:
                return
            
            # Check if file should be scanned
            if not self._should_scan_file(file_path):
                return
            
            # Perform scan
            threat = self._scan_file(file_path)
            
            # Mark as scanned
            self._scanned_files.add(file_key)
            
            # Clean up old entries (keep last 1000)
            if len(self._scanned_files) > 1000:
                self._scanned_files = set(list(self._scanned_files)[500:])
            
            # Emit threat if found
            if threat:
                self.threat_detected.emit(threat)
    
    def _should_scan_file(self, file_path: Path) -> bool:
        """Determine if a file should be scanned based on its type."""
        if not file_path.exists():
            return False
        
        ext = file_path.suffix.lower()

        # Never quarantine/lock active SQLite databases or system lock files
        if ext in {".db", ".db-journal", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".lock"}:
            return False

        # Skip excluded extensions first
        if ext and ext in set(self.settings.excluded_extensions):
            return False

        # Skip excluded folders
        excluded = self.settings.excluded_folders
        str_path = str(file_path)
        if any(excl in str_path for excl in excluded):
            return False

        high_priority_exts = [
            ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1",
            ".vbs", ".js", ".jar", ".msi", ".scr", ".com"
        ]
        if ext in high_priority_exts:
            return True

        # Check file size (respect user cap)
        max_mb = self.settings.max_file_size_mb
        try:
            size_mb = file_path.stat().st_size / (1024 * 1024)
            if size_mb > max_mb and not self.settings.scan_large_files:
                return False
        except Exception:
            return False

        return True
    
    def _scan_file(self, file_path: Path) -> Optional[ThreatItem]:
        """Scan a file for threats."""
        try:
            threat_type, reason = self.signature_checker.classify_threat(
                file_path, 
                max_size_mb=self.settings.max_file_size_mb,
                use_cache=False,  # Don't use cache for real-time scanning
                yara_enabled=self.settings.yara_enabled,
                behavioral_enabled=self.settings.behavioral_enabled,
                heuristic_sensitivity=self.settings.heuristic_sensitivity,
            )
            
            if threat_type:
                threat = ThreatItem(
                    path=str(file_path),
                    threat_type=threat_type,
                    reason=reason,
                    severity="high" if threat_type == ThreatType.KNOWN else "medium",
                )
                
                if self.quarantine and self.quarantine.db:
                    self.quarantine.db.increment_stat("threats_blocked", 1)

                if self.settings.auto_quarantine and threat_type != ThreatType.TEST and self.quarantine and self.quarantine.db:
                    record = self.quarantine.quarantine(file_path, threat_type.value, reason)
                    if record:
                        threat.action = "quarantined"
                        if self.logger and self.logger.db:
                            self.logger.log_threat_quarantined(file_path.name)

                if self.logger and self.logger.db:
                    self.logger.log_threat_found(str(file_path), threat_type.value)

                return threat
                
        except Exception:
            pass
        
        return None
    
    def scan_file_now(self, file_path: Path) -> Optional[ThreatItem]:
        """Manually trigger a scan of a specific file."""
        if not file_path.exists():
            return None
        
        return self._scan_file(file_path)
    
    def get_statistics(self) -> dict:
        """Get real-time protection statistics."""
        return {
            "enabled": self._enabled,
            "watched_paths": len(self._watched_paths),
            "watched_paths_list": [str(p) for p in self._watched_paths],
            "recently_scanned": len(self._scanned_files),
        }
