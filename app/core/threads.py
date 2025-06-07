
"""
Thread classes for the SecureShield Antivirus GUI.
"""

import time
import datetime
import logging
import psutil
import os
import hashlib
from PyQt5.QtCore import QThread, pyqtSignal

from app.core.quarantine import quarantine_manager
import threading
from typing import Dict, TYPE_CHECKING

if TYPE_CHECKING:
    from app.core.scanner import Scanner

logger = logging.getLogger(__name__)

class SystemMonitor(QThread):
    """
    Thread for monitoring system resources.
    
    This class monitors CPU, memory, and disk usage and emits updates.
    It integrates with the scanner for resource management.
    
    Features:
    - CPU usage monitoring
    - Memory usage monitoring
    - Disk usage monitoring
    - Resource threshold alerts
    """
    stats_updated = pyqtSignal(dict)
    
    def __init__(self, scanner: 'Scanner' = None):
        """
        Initialize the system monitor.
        
        Args:
            scanner: Optional Scanner instance for resource management
        """
        super().__init__()
        self.running = True
        self.scanner = scanner
        self._lock = threading.Lock()
        self._last_stats = None
        self._thresholds = {
            'cpu': 90,  # CPU usage threshold
            'memory': 90,  # Memory usage threshold
            'disk': 90  # Disk usage threshold
        }
    
    def run(self):
        """Run the system monitoring loop."""
        while self.running:
            try:
                # Get system stats
                cpu_percent = psutil.cpu_percent(interval=1)
                memory = psutil.virtual_memory()
                disk = psutil.disk_usage('/')
                
                # Check thresholds
                stats = {
                    'cpu': cpu_percent,
                    'memory': memory.percent,
                    'disk': disk.percent,
                    'memory_used': memory.used / (1024 ** 3),  # Convert to GB
                    'memory_total': memory.total / (1024 ** 3),  # Convert to GB
                    'disk_used': disk.used / (1024 ** 3),  # Convert to GB
                    'disk_total': disk.total / (1024 ** 3)  # Convert to GB
                }
                
                # Check for threshold violations
                self._check_thresholds(stats)
                
                # Emit stats update
                self.stats_updated.emit(stats)
                
                # Adjust scan priority based on resource usage
                self._adjust_scan_priority(stats)
                
                time.sleep(2)  # Update every 2 seconds
                
            except Exception as e:
                logger.error(f"Error in system monitor: {str(e)}")
    
    def stop(self):
        """Stop the monitoring thread."""
        self.running = False
        self.wait()
    
    def _check_thresholds(self, stats: Dict):
        """Check if any resource usage exceeds thresholds."""
        with self._lock:
            for resource, threshold in self._thresholds.items():
                if stats[resource] > threshold:
                    logger.warning(f"Resource threshold exceeded: {resource} usage: {stats[resource]}%")
                    if self.scanner:
                        self.scanner._handle_resource_alert(resource, stats[resource])
    
    def _adjust_scan_priority(self, stats: Dict):
        """Adjust scan priority based on system resource usage."""
        if self.scanner:
            # Reduce scan priority if resources are high
            if stats['cpu'] > 80 or stats['memory'] > 80 or stats['disk'] > 80:
                self.scanner._reduce_scan_priority()
            # Increase scan priority if resources are low
            elif stats['cpu'] < 50 and stats['memory'] < 50 and stats['disk'] < 50:
                self.scanner._increase_scan_priority()


class ScanThread(QThread):
    """
    Thread for running antivirus scans in the background.
    
    This class manages scan operations and integrates with the scanner.
    
    Features:
    - Background scanning
    - Progress tracking
    - Threat detection
    - Resource management
    """
    progress_updated = pyqtSignal(int, str, str)  # progress, status, current_file
    scan_finished = pyqtSignal(dict)  # results dict
    threat_found = pyqtSignal(dict)  # threat info dict
    
    def __init__(self, scanner: 'Scanner' = None, scan_type="quick"):
        """
        Initialize the scan thread.
        
        Args:
            scanner: Scanner instance that owns this thread
            scan_type: Type of scan ('quick' or 'full')
        """
        super().__init__()
        self.scanner = scanner
        self.scan_type = scan_type
        self.scan_paths = []
        self.auto_clean = False
        self._is_running = False
        self._lock = threading.Lock()
        self._priority = 1.0  # Normal priority (0.0 - 1.0)
        self.scanned_files = 0
        self.total_files = 0
        self.threats_found = []
    
    def set_auto_clean(self, enabled):
        """Set whether to automatically quarantine detected threats."""
        self.auto_clean = enabled
    
    def set_priority(self, priority: float):
        """
        Set scan priority (0.0 - 1.0).
        
        Args:
            priority: Priority level (0.0 - 1.0)
        """
        with self._lock:
            self._priority = max(0.0, min(1.0, priority))
    
    def _init_virus_db(self):
        """Lazy initialization of virus database to avoid circular imports."""
        if self.scanner and not hasattr(self, 'virus_db'):
            self.virus_db = self.scanner.virus_db
    
    def count_files(self, path):
        """Count files in a directory recursively."""
        try:
            count = 0
            for root, _, files in os.walk(path):
                count += len(files)
            return count
        except Exception as e:
            logger.error(f"Error counting files in {path}: {str(e)}")
            return 0
    
    def _count_total_files(self) -> int:
        """Count total number of files to be scanned."""
        total = 0
        for path in self.scan_paths:
            if not self._is_running:
                return 0
                
            if os.path.isfile(path):
                total += 1
            elif os.path.isdir(path):
                for root, _, files in os.walk(path):
                    if not self._is_running:
                        return 0
                    total += len(files)
        return total
    
    def scan_file(self, file_path):
        """Scan a single file using the scanner."""
        if not self._is_running:
            return
            
        try:
            # Skip files that are too large
            if os.path.getsize(file_path) > getattr(self.scanner, '_max_file_size', 100 * 1024 * 1024):  # Default 100MB
                logger.debug(f"Skipping large file: {file_path}")
                return
            
            # Update progress
            with self._lock:
                self.scanned_files += 1
                progress = int((self.scanned_files / max(1, self.total_files)) * 100)
            
            self.progress_updated.emit(progress, "Scanning", file_path)
            
            # Delegate scanning to the scanner
            result = self.scanner.scan_file(file_path, self.scan_type)
            
            if result and result.get('infected', False):
                threat_info = {
                    'file': file_path,
                    'hash': result.get('file_hash', ''),
                    'threats': result.get('threats', []),
                    'timestamp': datetime.datetime.now().isoformat(),
                    'scan_type': self.scan_type
                }
                
                with self._lock:
                    self.threats_found.append(threat_info)
                
                # Emit threat found signal
                self.threat_found.emit(threat_info)
                
                # Auto-clean if enabled
                if self.auto_clean and result.get('quarantined', False):
                    logger.info(f"Quarantined: {file_path}")
        
        except Exception as e:
            logger.error(f"Error scanning {file_path}: {e}", exc_info=True)
    
    def scan_directory(self, path):
        """Scan a directory recursively."""
        if not self._is_running:
            return
            
        try:
            if os.path.isfile(path):
                self.scan_file(path)
                return
                
            with os.scandir(path) as it:
                for entry in it:
                    if not self._is_running:
                        return
                        
                    try:
                        if entry.is_file():
                            self.scan_file(entry.path)
                        elif entry.is_dir() and not entry.is_symlink():
                            self.scan_directory(entry.path)
                    except (PermissionError, OSError) as e:
                        logger.warning(f"Access denied to {entry.path}: {e}")
                        continue
        except (PermissionError, OSError) as e:
            logger.warning(f"Access denied to {path}: {e}")
    
    def run(self):
        """Run the scan in a separate thread."""
        import time
        start_time = time.time()
        
        try:
            with self._lock:
                self._is_running = True
                self.scanned_files = 0
                self.threats_found = []
            
            # Count total files if not already done
            self.progress_updated.emit(0, "Counting files...", "")
            self.total_files = self._count_total_files()
            
            if self.total_files == 0:
                logger.warning("No files found to scan in the specified paths")
                self.scan_finished.emit({
                    'error': 'No files found to scan',
                    'completed': False,
                    'scan_type': self.scan_type
                })
                return
            
            # Start scanning
            self.progress_updated.emit(0, "Starting scan...", "")
            
            for path in self.scan_paths:
                if not self._is_running:
                    break
                if os.path.isfile(path):
                    self.scan_file(path)
                elif os.path.isdir(path):
                    self.scan_directory(path)
            
            # Calculate scan time
            scan_time = round(time.time() - start_time, 2)
            
            # Emit final results
            results = {
                'scanned': self.scanned_files,
                'total_files': self.total_files,
                'threats_found': len(self.threats_found),
                'threats': self.threats_found,
                'scan_time': scan_time,
                'completed': self._is_running,
                'scan_type': self.scan_type
            }
            self.scan_finished.emit(results)
            
        except Exception as e:
            logger.error(f"Error during scan: {e}", exc_info=True)
            self.scan_finished.emit({
                'error': str(e),
                'completed': False,
                'scan_type': self.scan_type
            })
        finally:
            with self._lock:
                self._is_running = False
    
    def stop(self):
        """Stop the scan."""
        with self._lock:
            self._is_running = False
        self.wait()
