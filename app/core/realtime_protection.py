import os
import logging
from typing import Dict, List, Optional, Set, Any, TYPE_CHECKING
import threading
from datetime import datetime
import time
import psutil

if TYPE_CHECKING:
    from .scanner import Scanner

logger = logging.getLogger(__name__)

class RealTimeProtection:
    """
    Real-time protection system for SecureShield Antivirus.
    
    This class monitors file system and process activity in real-time to detect and prevent malicious activity.
    It integrates with the scanner for comprehensive threat detection.
    
    Features:
    - File system monitoring
    - Process monitoring
    - Behavior analysis
    - Threat categorization
    - Real-time alerts
    """
    
    def __init__(self, scanner: 'Scanner' = None):
        """
        Initialize the real-time protection system.
        
        Args:
            scanner: Optional Scanner instance for scanning
        """
        self.scanner = scanner
        self._monitoring = False
        self._monitor_thread = None
        self._process_monitor_thread = None
        self._file_monitor = None
        self._process_monitor = None
        self._watched_directories: Set[str] = set()
        self._excluded_directories: Set[str] = set()
        self._suspicious_processes: Dict[int, Dict] = {}
        self._last_scan_time: Dict[str, float] = {}
        self._lock = threading.Lock()
        
        # Initialize excluded directories
        self._initialize_excluded_directories()
        
        # Start monitoring threads if scanner is provided
        if self.scanner is not None:
            self._start_monitoring()
    
    def _initialize_excluded_directories(self) -> None:
        """Initialize default excluded directories."""
        self._excluded_directories.update({
            os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), '*'),
            os.path.join(os.environ.get('ProgramFiles', 'C:\\Program Files'), '*'),
            os.path.join(os.environ.get('ProgramFiles(x86)', 'C:\\Program Files (x86)'), '*'),
            os.path.join(os.environ.get('APPDATA', ''), '*'),
            os.path.join(os.environ.get('TEMP', ''), '*'),
            os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'Temp', '*'),
        })
    
    def _start_monitoring(self):
        """Start monitoring threads."""
        with self._lock:
            if not self._monitoring:
                self._monitoring = True
                self._monitor_thread = threading.Thread(target=self._monitor_file_system)
                self._process_monitor_thread = threading.Thread(target=self._monitor_processes)
                self._monitor_thread.daemon = True
                self._process_monitor_thread.daemon = True
                self._monitor_thread.start()
                self._process_monitor_thread.start()
    
    def analyze_behavior(self, file_path: str) -> List[Dict[str, Any]]:
        """
        Analyze file behavior for potential threats.
        
        Args:
            file_path: Path to the file to analyze
            
        Returns:
            List of detected threats, empty if none found
        """
        threats = []
        try:
            # Check file extension against known risky types
            _, ext = os.path.splitext(file_path.lower())
            risky_extensions = {
                '.exe': 'High',
                '.dll': 'High',
                '.bat': 'High',
                '.ps1': 'High',
                '.vbs': 'High',
                '.js': 'Medium',
                '.jse': 'Medium',
                '.wsf': 'Medium',
                '.wsh': 'Medium',
                '.msi': 'High',
                '.com': 'High',
                '.pif': 'High',
                '.application': 'High',
                '.gadget': 'High',
                '.msp': 'High',
                '.mst': 'High',
                '.cpl': 'High',
                '.msc': 'High',
                '.msh1': 'High',
                '.msh2': 'High',
                '.mshxml': 'High',
                '.msh1xml': 'High',
                '.msh2xml': 'High',
                '.ps1xml': 'High',
                '.ps2xml': 'High',
                '.psc1': 'High',
                '.psc2': 'High',
                '.msh': 'High',
                '.scf': 'Low',
                '.lnk': 'Low',
                '.inf': 'Medium',
                '.reg': 'High',
                '.doc': 'Medium',
                '.dot': 'Medium',
                '.xls': 'Medium',
                '.xlt': 'Medium',
                '.xlm': 'Medium',
                '.xll': 'High',
                '.xla': 'Medium',
                '.xla': 'Medium',
                '.ppt': 'Medium',
                '.pot': 'Medium',
                '.pps': 'Medium',
                '.ppam': 'Medium',
                '.pptm': 'High',
                '.potm': 'High',
                '.ppsm': 'High',
                '.ppam': 'High',
                '.sldm': 'High',
                '.pptx': 'High',
                '.potx': 'High',
                '.ppsx': 'High',
                '.sldx': 'High'
            }
            
            if ext in risky_extensions:
                risk_level = risky_extensions[ext]
                threats.append({
                    'threat_name': f'SuspiciousFileExtension.{ext[1:].upper()}',
                    'threat_type': 'Behavior',
                    'threat_level': risk_level,
                    'description': f'File has a potentially risky extension: {ext}',
                    'risk_level': risk_level.lower()
                })
            
            # Check file attributes for hidden or system files
            try:
                if os.name == 'nt':  # Windows specific
                    import win32api, win32con
                    attrs = win32api.GetFileAttributes(file_path)
                    if attrs & (win32con.FILE_ATTRIBUTE_HIDDEN | win32con.FILE_ATTRIBUTE_SYSTEM):
                        threats.append({
                            'threat_name': 'HiddenOrSystemFile',
                            'threat_type': 'Behavior',
                            'threat_level': 'Medium',
                            'description': 'File has hidden or system attributes set',
                            'risk_level': 'medium'
                        })
            except Exception as e:
                logger.debug(f"Could not check file attributes for {file_path}: {e}")
            
            # Check file size (very small or very large executables can be suspicious)
            try:
                file_size = os.path.getsize(file_path)
                if ext in ['.exe', '.dll', '.sys']:
                    if file_size < 1024:  # Less than 1KB
                        threats.append({
                            'threat_name': 'SuspiciousFileSize',
                            'threat_type': 'Behavior',
                            'threat_level': 'Medium',
                            'description': f'Executable file is unusually small: {file_size} bytes',
                            'risk_level': 'medium'
                        })
                    elif file_size > 100 * 1024 * 1024:  # Larger than 100MB
                        threats.append({
                            'threat_name': 'SuspiciousFileSize',
                            'threat_type': 'Behavior',
                            'threat_level': 'Low',
                            'description': f'Executable file is unusually large: {file_size/1024/1024:.2f} MB',
                            'risk_level': 'low'
                        })
            except Exception as e:
                logger.debug(f"Could not check file size for {file_path}: {e}")
            
        except Exception as e:
            logger.warning(f"Error during behavior analysis of {file_path}: {e}")
        
        return threats

    def _should_scan_file(self, file_path: str) -> bool:
        """Determine if a file should be scanned.
        
        Args:
            file_path: Path to the file to check
            
        Returns:
            bool: True if the file should be scanned, False otherwise
        """
        try:
            # Skip directories
            if not os.path.isfile(file_path):
                return False
                
            # Skip files that are too large
            if os.path.getsize(file_path) > 100 * 1024 * 1024:  # 100MB
                return False
                
            # Skip excluded directories
            if any(file_path.lower().startswith(excluded.lower()) 
                   for excluded in self._excluded_directories):
                return False
                
            # Skip recently scanned files
            current_time = time.time()
            if file_path in self._last_scan_time:
                if current_time - self._last_scan_time[file_path] < 60:  # Only scan once per minute
                    return False
                    
            return True
            
        except Exception as e:
            logger.error(f"Error checking if file should be scanned {file_path}: {str(e)}")
            return False
    
    def _monitor_file_system(self):
        """Monitor file system activity for suspicious changes."""
        while self._monitoring:
            try:
                # Check for new files in watched directories
                for dir_path in self._watched_directories:
                    try:
                        for root, _, files in os.walk(dir_path):
                            for file in files:
                                file_path = os.path.join(root, file)
                                if self._should_scan_file(file_path):
                                    self._check_file(file_path)
                    except Exception as e:
                        logger.error(f"Error scanning directory {dir_path}: {e}")
                
                time.sleep(1)
                
            except Exception as e:
                logger.error(f"Error in file system monitoring: {e}")
                time.sleep(10)  # Wait before retrying
    
    def _monitor_processes(self):
        """Monitor process activity for suspicious behavior."""
        while self._monitoring:
            try:
                # Get current processes
                current_processes = set()
                for proc in psutil.process_iter(['pid', 'name', 'username']):
                    try:
                        current_processes.add(proc.pid)
                        self._check_process(proc)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                    except Exception as e:
                        logger.error(f"Error checking process {proc.pid}: {str(e)}")
                
                # Remove terminated processes from suspicious list
                for pid in list(self._suspicious_processes.keys()):
                    if pid not in current_processes:
                        del self._suspicious_processes[pid]
                
                time.sleep(1)  # Check every second
                
            except Exception as e:
                logger.error(f"Error in process monitor thread: {str(e)}")
                time.sleep(5)  # Wait before retrying
    
    def _check_file(self, file_path: str) -> None:
        """
        Check a file for suspicious activity.
        
        Args:
            file_path: Path to the file to check
        """
        try:
            if self.scanner is None:
                logger.error("Scanner not initialized in RealTimeProtection")
                return
                
            # Skip excluded directories
            if any(file_path.lower().startswith(excluded.lower()) 
                   for excluded in self._excluded_directories):
                return
                
            # Skip if recently scanned
            current_time = time.time()
            if file_path in self._last_scan_time:
                if current_time - self._last_scan_time[file_path] < 60:  # Only scan once per minute
                    return
            
            try:
                # Scan the file
                result = self.scanner.scan_file(file_path)
                self._last_scan_time[file_path] = current_time
                
                if result and result.get('infected', False):
                    self._handle_threat(result)
            except Exception as e:
                logger.error(f"Error scanning file {file_path}: {str(e)}")
                
        except Exception as e:
            logger.error(f"Error in _check_file for {file_path}: {str(e)}")
    
    def _check_process(self, process: psutil.Process) -> None:
        """Check a process for suspicious behavior."""
        try:
            # Get process details
            process_info = {
                'name': process.name(),
                'username': process.username(),
                'create_time': process.create_time(),
                'memory_usage': process.memory_info().rss,
                'num_threads': process.num_threads()
            }
            
            # Check for suspicious process behavior
            if self._is_suspicious_process(process_info):
                self._suspicious_processes[process.pid] = process_info
                self._handle_suspicious_process(process)
                
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        except Exception as e:
            logger.error(f"Error checking process {process.pid}: {str(e)}")
    
    def _is_suspicious_process(self, process_info: Dict[str, Any]) -> bool:
        """Determine if a process is suspicious."""
        try:
            # Check for suspicious characteristics
            suspicious = False
            
            # Check memory usage
            if process_info['memory_usage'] > 100 * 1024 * 1024:  # > 100MB
                suspicious = True
                
            # Check number of threads
            if process_info['num_threads'] > 100:
                suspicious = True
                
            # Check process name
            if any(suspicious_name in process_info['name'].lower() 
                   for suspicious_name in ['bot', 'miner', 'trojan', 'virus']):
                suspicious = True
                
            return suspicious
            
        except Exception as e:
            logger.error(f"Error checking process: {str(e)}")
            return False
    
    def _handle_threat(self, threat: Dict):
        """Handle detected threat and notify scanner."""
        try:
            with self._lock:
                # Log threat
                logger.warning(f"Threat detected: {threat}")
                
                # Notify scanner
                if self.scanner:
                    self.scanner._update_stats(threat)
                
                # Take action based on threat severity
                severity = threat.get('severity', 'unknown')
                if severity in ['critical', 'high']:
                    # Quarantine critical threats
                    self._quarantine_file(threat['file'])
                elif severity == 'medium':
                    # Alert user for medium severity threats
                    logger.warning(f"Medium severity threat: {threat}")
                
        except Exception as e:
            logger.error(f"Error handling threat: {e}")
    
    def _handle_suspicious_process(self, process: psutil.Process) -> None:
        """Handle suspicious processes."""
        try:
            # Log the suspicious process
            logger.warning(f"Suspicious process detected: PID {process.pid} - {process.name()}")
            
            # Check process files
            for file in process.open_files():
                self._check_file(file.path)
                
            # Notify the user
            self._notify_user(f"Suspicious process detected: {process.name()}",
                            f"PID: {process.pid}, Threads: {process.num_threads()}")
            
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        except Exception as e:
            logger.error(f"Error handling suspicious process {process.pid}: {str(e)}")
    
    def _notify_user(self, title: str, message: str) -> None:
        """Notify the user about security events."""
        try:
            # Implement user notification system here
            # This could be:
            # - System tray notification
            # - GUI alert
            # - Email notification
            logger.info(f"Notification: {title} - {message}")
            
        except Exception as e:
            logger.error(f"Error sending notification: {str(e)}")
    
    def add_watch_directory(self, directory: str) -> bool:
        """
        Add a directory to watch for real-time protection.
        
        Args:
            directory: Directory path to watch
            
        Returns:
            bool: True if successfully added, False otherwise
        """
        try:
            if not os.path.exists(directory):
                return False
                
            self._watched_directories.add(directory)
            return True
            
        except Exception as e:
            logger.error(f"Error adding watch directory {directory}: {str(e)}")
            return False
    
    def remove_watch_directory(self, directory: str) -> bool:
        """
        Remove a directory from real-time protection.
        
        Args:
            directory: Directory path to remove
            
        Returns:
            bool: True if successfully removed, False otherwise
        """
        try:
            if directory in self._watched_directories:
                self._watched_directories.remove(directory)
                return True
            return False
            
        except Exception as e:
            logger.error(f"Error removing watch directory {directory}: {str(e)}")
            return False
    
    def get_status(self) -> Dict[str, Any]:
        """Get current real-time protection status."""
        return {
            'monitoring': self._monitoring,
            'watched_directories': list(self._watched_directories),
            'suspicious_processes': len(self._suspicious_processes),
            'last_scan_time': datetime.now().isoformat()
        }
    
    def stop_monitoring(self) -> None:
        """Stop all monitoring threads."""
        self._monitoring = False
        if self._monitor_thread and self._monitor_thread.is_alive():
            self._monitor_thread.join()
        if self._process_monitor_thread and self._process_monitor_thread.is_alive():
            self._process_monitor_thread.join()

# Singleton instance
realtime_protection = RealTimeProtection()
