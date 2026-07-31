"""QThread-based scanning engine."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Optional

from PyQt5.QtCore import QThread, pyqtSignal

from sentinel.core.logger import ActivityLogger
from sentinel.core.models import ScanReport, ScanType, ThreatItem, ThreatType
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.settings import SettingsStore
from sentinel.core.signatures import SignatureChecker, SignatureDB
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
        self.logger = logger or ActivityLogger(None)
        self.quarantine = quarantine or QuarantineManager(None)
        self.max_workers = max_workers
        
        self.signature_db = SignatureDB()
        self.signature_checker = SignatureChecker(self.signature_db)
        
        self._stopped = False
        self._files_checked = 0
        self._threats_found = []
        self._started_at: Optional[datetime] = None
        self._thread_pool: Optional[ThreadPoolExecutor] = None

    def stop(self) -> None:
        self._stopped = True
        if self._thread_pool:
            self._thread_pool.shutdown(wait=False)

    def run(self) -> None:
        self._stopped = False
        self._files_checked = 0
        self._threats_found = []
        self._started_at = datetime.now()
        
        roots = self._get_scan_roots()
        excluded = self.settings.excluded_folders
        max_size_mb = self.settings.max_file_size_mb
        scan_large = self.settings.scan_large_files
        
        # Collect all files with priorities
        all_files = self._collect_files_with_priority(roots, excluded)
        
        # Sort by priority (high first)
        all_files.sort(key=lambda x: self._priority_value(x[1]), reverse=True)
        
        total_files = len(all_files)
        processed = 0
        
        # Use thread pool for parallel scanning
        self._thread_pool = ThreadPoolExecutor(max_workers=self.max_workers)
        
        futures = {}
        for file_path, priority in all_files:
            if self._stopped:
                break
            
            future = self._thread_pool.submit(
                self._scan_file,
                file_path,
                max_size_mb,
                scan_large
            )
            futures[future] = file_path
        
        # Process completed scans
        for future in as_completed(futures):
            if self._stopped:
                break
            
            file_path = futures[future]
            try:
                result = future.result()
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
                    self.msleep(1)
                    
            except Exception:
                pass
        
        if self._thread_pool:
            self._thread_pool.shutdown(wait=True)
        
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
        files = []
        for root in roots:
            for file_path in self._walk_directory(root, excluded):
                priority = self.signature_checker.get_file_priority(file_path)
                files.append((file_path, priority))
                if len(files) > 50000:  # Limit total files
                    break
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
        try:
            for item in root.rglob("*"):
                if self._stopped:
                    break
                
                if not item.is_file():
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
            
            threat_type, reason = self.signature_checker.classify_threat(file_path, max_size_mb)
            
            if threat_type:
                threat = ThreatItem(
                    path=str(file_path),
                    threat_type=threat_type,
                    reason=reason,
                    severity="high" if threat_type == ThreatType.KNOWN else "medium",
                )
                
                if self.settings.auto_quarantine and threat_type != ThreatType.TEST:
                    self.quarantine.quarantine(file_path, threat_type.value, reason)
                
                return threat
                    
        except (OSError, PermissionError):
            pass
        
        return None
