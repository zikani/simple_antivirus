"""QThread-based scanning engine."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from PyQt5.QtCore import QThread, pyqtSignal

from sentinel.core.logger import ActivityLogger
from sentinel.core.models import ScanReport, ScanType, ThreatItem, ThreatType
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.settings import SettingsStore
from sentinel.core.signatures import SignatureChecker, SignatureDB
from sentinel.core.signature_db import SignatureDatabase
from sentinel.utils.paths import full_scan_roots, quarantine_dir, quick_scan_roots


class ScanEngine(QThread):
    progress = pyqtSignal(int, str)  # percentage, current_file
    threat_found = pyqtSignal(ThreatItem)
    finished = pyqtSignal(ScanReport)

    def __init__(
        self,
        scan_type: ScanType,
        custom_path: Optional[str] = None,
        settings: Optional[SettingsStore] = None,
        logger: Optional[ActivityLogger] = None,
        quarantine: Optional[QuarantineManager] = None,
        max_workers: int = 4,
    ):
        super().__init__()
        self.scan_type = scan_type
        self.custom_path = custom_path
        self.settings = settings or SettingsStore()
        self._settings_data = self.settings._data.copy()
        self.logger = logger
        self.quarantine = quarantine
        self.signature_db = SignatureDatabase()
        self.signature_checker = SignatureChecker(self.signature_db)
        
        self._stopped = False
        self._files_checked = 0
        self._threats_found = []
        self._started_at: Optional[datetime] = None

    def stop(self) -> None:
        self._stopped = True

    def run(self) -> None:
        self._stopped = False
        self._files_checked = 0
        self._threats_found = []
        self._started_at = datetime.now()
        
        print(f"[DEBUG] ScanEngine.run() started, scan_type={self.scan_type}")
        
        # Create all objects in this thread to avoid Qt threading issues
        from sentinel.core.database import Database
        
        print(f"[DEBUG] Creating settings...")
        # Recreate settings from stored data
        self.settings = SettingsStore()
        self.settings._data = self._settings_data
        
        print(f"[DEBUG] Creating database and logger...")
        # Create database and logger
        db = Database()
        self.logger = ActivityLogger(db)
        
        print(f"[DEBUG] Creating quarantine manager...")
        # Create quarantine manager
        self.quarantine = QuarantineManager(db)
        
        print(f"[DEBUG] Creating signature DB and checker...")
        # Create signature DB and checker
        self.signature_db = SignatureDatabase()
        self.signature_checker = SignatureChecker(self.signature_db)
        
        print(f"[DEBUG] Getting scan roots...")
        roots = self._get_scan_roots()
        print(f"[DEBUG] Scan roots: {roots}")
        
        excluded = self.settings.excluded_folders
        max_size_mb = self.settings.max_file_size_mb
        scan_large = self.settings.scan_large_files
        
        print(f"[DEBUG] Excluded folders: {excluded}")
        print(f"[DEBUG] Max file size: {max_size_mb}MB, scan large: {scan_large}")
        
        if self.settings.local_diagnostics:
            self.logger.log("INFO", f"Scan roots: {roots}")
        
        # Collect all files with priorities
        all_files = self._collect_files_with_priority(roots, excluded)
        
        if self.settings.local_diagnostics:
            self.logger.log("INFO", f"Files queued for scan: {len(all_files)}")
        
        # Sort by priority (high first)
        all_files.sort(key=lambda x: self._priority_value(x[1]), reverse=True)
        
        total_files = len(all_files)
        processed = 0
        
        # If no files found, emit progress and finish
        if total_files == 0:
            print(f"[DEBUG] No files found to scan")
            self.progress.emit(0, "No files found to scan")
            self.msleep(500)
            self.progress.emit(100, "Scan complete")
            self.msleep(500)
            self._finish_scan()
            return
        
        print(f"[DEBUG] Starting to scan {total_files} files...")
        # Scan files sequentially in this thread to avoid Qt threading issues
        for i, (file_path, priority) in enumerate(all_files):
            if self._stopped:
                print(f"[DEBUG] Scan stopped by user")
                break
            
            if i == 0:
                print(f"[DEBUG] Scanning first file: {file_path}")
            
            try:
                result = self._scan_file(file_path, max_size_mb, scan_large)
                if result:
                    self._threats_found.append(result)
                    self.threat_found.emit(result)
                
                self._files_checked += 1
                processed += 1
                
                if total_files > 0:
                    pct = int((processed / total_files) * 100)
                else:
                    pct = min(100, int(processed / 10))
                
                self.progress.emit(pct, str(file_path))
                
                if processed % 50 == 0:
                    print(f"[DEBUG] Processed {processed}/{total_files} files")
                    self.msleep(1)
                    
            except Exception as e:
                print(f"[DEBUG] Error scanning file {file_path}: {e}")
                pass
        
        print(f"[DEBUG] Scan loop completed, processed {processed} files")
        
        self._finish_scan()
    
    def _finish_scan(self) -> None:
        """Finish scan and emit report."""
        finished_at = datetime.now()
        duration = (finished_at - self._started_at).total_seconds()
        
        report = ScanReport(
            scan_type=self.scan_type,
            files_checked=self._files_checked,
            threats_found=len(self._threats_found),
            duration_seconds=duration,
            started_at=self._started_at,
            finished_at=finished_at,
            threats=self._threats_found,
        )
        
        self.logger.log("INFO", f"Scan finished: {self._files_checked} files checked, {len(self._threats_found)} threats found")
        self.finished.emit(report)

    def _get_scan_roots(self) -> list[Path]:
        if self.scan_type == ScanType.QUICK:
            return quick_scan_roots()
        elif self.scan_type == ScanType.FULL:
            return full_scan_roots()
        elif self.scan_type == ScanType.CUSTOM and self.custom_path:
            return [Path(self.custom_path)]
        return []

    def _collect_files_with_priority(self, roots: list[Path], excluded: list[str]) -> list[tuple[Path, str]]:
        """Collect all files with their scan priorities."""
        print(f"[DEBUG] _collect_files_with_priority called with {len(roots)} roots")
        files = []
        for i, root in enumerate(roots):
            print(f"[DEBUG] Processing root {i+1}/{len(roots)}: {root}")
            file_count = 0
            for file_path in self._walk_directory(root, excluded):
                priority = self.signature_checker.get_file_priority(file_path)
                files.append((file_path, priority))
                file_count += 1
                if len(files) > 50000:  # Limit total files
                    print(f"[DEBUG] Reached file limit of 50000")
                    break
                if file_count % 1000 == 0:
                    print(f"[DEBUG] Collected {file_count} files from {root}")
            print(f"[DEBUG] Finished root {root}, collected {file_count} files")
        print(f"[DEBUG] Total files collected: {len(files)}")
        return files
    
    def _priority_value(self, priority: str) -> int:
        """Convert priority string to numeric value for sorting."""
        priority_map = {
            "high": 3,
            "medium": 2,
            "normal": 1,
            "low": 0
        }
        return priority_map.get(priority, 1)

    def _walk_directory(self, root: Path, excluded: list[str]):
        excluded_exts = set(self.settings.excluded_extensions) if self.settings else set()
        try:
            for item in root.rglob("*"):
                if self._stopped:
                    break
                
                if not item.is_file():
                    continue
                
                if excluded_exts and item.suffix.lower() in excluded_exts:
                    continue

                str_path = str(item)
                if any(excl in str_path for excl in excluded):
                    continue
                
                if quarantine_dir() in item.parents:
                    continue
                
                yield item
        except (OSError, PermissionError):
            pass

    def _scan_file(self, file_path: Path, max_size_mb: int, scan_large: bool) -> Optional[ThreatItem]:
        try:
            size_mb = file_path.stat().st_size / (1024 * 1024)
            if size_mb > max_size_mb and not scan_large:
                return None
            
            use_cache = self.settings.scan_cache_enabled if self.settings else True
            yara_on = self.settings.yara_enabled if self.settings else True
            behav_on = self.settings.behavioral_enabled if self.settings else True
            sensitivity = self.settings.heuristic_sensitivity if self.settings else "medium"
            threat_type, reason = self.signature_checker.classify_threat(
                file_path,
                max_size_mb,
                use_cache=use_cache,
                yara_enabled=yara_on,
                behavioral_enabled=behav_on,
                heuristic_sensitivity=sensitivity,
            )
            
            if threat_type:
                threat = ThreatItem(
                    path=str(file_path),
                    threat_type=threat_type,
                    reason=reason,
                    severity="high" if threat_type == ThreatType.KNOWN else "medium",
                    action="detected"
                )
                
                if self.quarantine and self.quarantine.db:
                    self.quarantine.db.increment_stat("threats_blocked", 1)

                if self.quarantine and self.settings and self.settings.auto_quarantine and threat_type != ThreatType.TEST:
                    self.quarantine.quarantine(file_path, threat_type.value, reason)
                    threat.action = "quarantined"
                
                return threat
                    
        except (OSError, PermissionError) as e:
            # Log permission errors but don't fail the scan
            pass
        except Exception as e:
            # Log unexpected errors
            pass
        
        return None
