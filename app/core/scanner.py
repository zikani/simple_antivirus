import os
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Optional, Set, Any
from datetime import datetime
from PyQt5.QtCore import QObject, pyqtSignal, pyqtSlot

from .config import Config
from .virus_database import VirusDatabase, SignatureType
from .realtime_protection import RealTimeProtection
from .threads import ScanThread
from .utils import calculate_file_hash, get_file_type

logger = logging.getLogger(__name__)

class Scanner(QObject):
    """
    Main scanner class that manages scanning operations.
    
    Signals:
        scan_progress(progress: int, status: str, current_file: str)
        scan_finished(results: dict)
        threat_found(threat_info: dict)
    """
    
    # Define signals
    scan_progress = pyqtSignal(int, str, str)
    scan_finished = pyqtSignal(dict)
    threat_found = pyqtSignal(dict)
    def __init__(self):
        """
        Initialize the scanner with core components.
        
        The scanner integrates with:
        - VirusDatabase for signature checking
        - SignatureDatabase for heuristic analysis
        - RealTimeProtection for real-time monitoring
        - ScanThread for background scanning
        """
        super().__init__()
        self.config = Config()
        self.virus_db = VirusDatabase()
        
        # Initialize scan configuration
        self.scan_type = 'quick'  # Default scan type
        self.scan_paths = []
        self.auto_clean = self.config.get('auto_quarantine', False)
        
        # Set up scanning state
        self._scanning = False
        self._scan_lock = threading.Lock()
        self._scan_progress = 0
        self._scan_total_files = 0
        
        # Load scanning preferences from config
        self._scan_archives = self.config.get('scan_archives', True)
        self._max_file_size = self.config.get('max_file_size', 100 * 1024 * 1024)  # Default 100MB
        self._excluded_paths = self.config.get('excluded_paths', [])
        
        # Initialize statistics
        self._scan_stats = {
            'severity': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'unknown': 0},
            'category': {'malware': 0, 'packed': 0, 'behavioral': 0, 'suspicious': 0, 'unknown': 0},
            'detections': {'signatures': 0, 'heuristics': 0, 'behavior': 0}
        }
        
        # Initialize thread pool
        self._executor = ThreadPoolExecutor(max_workers=self.config.get('max_threads', 4))
        
        # Initialize real-time protection with this scanner instance
        self.realtime = RealTimeProtection(scanner=self)
        
        # Configure scan thread with settings from config
        self.scan_thread = None
        self._create_scan_thread()
        
        # Connect signals
        self._connect_scan_thread_signals()
        
    def _create_scan_thread(self):
        """Create and configure a new scan thread."""
        if self.scan_thread and self.scan_thread.isRunning():
            self.scan_thread.stop()
            self.scan_thread.wait()
            
        self.scan_thread = ScanThread(scanner=self)
        self.scan_thread.set_auto_clean(self.auto_clean)
        self._connect_scan_thread_signals()
    
    def _connect_scan_thread_signals(self):
        """Connect scan thread signals to local slots."""
        if not self.scan_thread:
            return
            
        try:
            self.scan_thread.progress_updated.disconnect()
            self.scan_thread.scan_finished.disconnect()
            self.scan_thread.threat_found.disconnect()
        except (TypeError, RuntimeError):
            pass  # No connections to disconnect
            
        self.scan_thread.progress_updated.connect(self._on_scan_progress)
        self.scan_thread.scan_finished.connect(self._on_scan_finished)
        self.scan_thread.threat_found.connect(self._on_threat_found)
    
    def start_scan(self):
        """Start a new scan with current configuration."""
        if self._scanning:
            logger.warning("Scan already in progress")
            return
            
        if not self.scan_paths:
            logger.error("No scan paths configured")
            self.scan_finished.emit({
                'error': 'No scan paths configured',
                'completed': False
            })
            return
            
        try:
            self._scanning = True
            self._scan_progress = 0
            self._scan_total_files = 0
            
            # Reset statistics
            self._scan_stats = {
                'severity': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'unknown': 0},
                'category': {'malware': 0, 'packed': 0, 'behavioral': 0, 'suspicious': 0, 'unknown': 0},
                'detections': {'signatures': 0, 'heuristics': 0, 'behavior': 0}
            }
            
            # Configure and start the scan thread
            self.scan_thread.scan_type = self.scan_type
            self.scan_thread.scan_paths = self.scan_paths
            self.scan_thread.auto_clean = self.auto_clean
            
            # Count total files first
            self.scan_progress.emit(0, "Counting files...", "")
            self._scan_total_files = self._count_total_files()
            
            # Start the scan
            self.scan_thread.start()
            
        except Exception as e:
            logger.error(f"Error starting scan: {str(e)}")
            self._scanning = False
            self.scan_finished.emit({
                'error': str(e),
                'completed': False
            })
    
    def stop_scan(self):
        """Stop the current scan if running."""
        if self.scan_thread and self.scan_thread.isRunning():
            self.scan_thread.stop()
            self.scan_thread.wait()
            self._scanning = False
    
    def _count_total_files(self) -> int:
        """Count total number of files to be scanned."""
        total = 0
        for path in self.scan_paths:
            if os.path.isfile(path):
                total += 1
            elif os.path.isdir(path):
                for root, _, files in os.walk(path):
                    total += len(files)
        return total
    
    @pyqtSlot(int, str, str)
    def _on_scan_progress(self, progress: int, status: str, current_file: str):
        """Handle scan progress updates."""
        self._scan_progress = progress
        self.scan_progress.emit(progress, status, current_file)
    
    @pyqtSlot(dict)
    def _on_threat_found(self, threat_info: Dict[str, Any]):
        """Handle threat detection."""
        # Update statistics
        for threat in threat_info.get('threats', []):
            severity = threat.get('severity', 'unknown').lower()
            if severity in self._scan_stats['severity']:
                self._scan_stats['severity'][severity] += 1
                
            category = threat.get('category', 'unknown').lower()
            if category in self._scan_stats['category']:
                self._scan_stats['category'][category] += 1
                
            detection_type = threat.get('detection_type', '').lower()
            if detection_type in self._scan_stats['detections']:
                self._scan_stats['detections'][detection_type] += 1
        
        # Emit signal
        self.threat_found.emit(threat_info)
    
    @pyqtSlot(dict)
    def _on_scan_finished(self, results: Dict[str, Any]):
        """Handle scan completion."""
        self._scanning = False
        
        # Add statistics to results
        results['stats'] = self._scan_stats
        results['scan_type'] = self.scan_type
        results['timestamp'] = datetime.now().isoformat()
        
        # Emit finished signal
        self.scan_finished.emit(results)
    
    def cleanup(self):
        """Clean up resources."""
        self.stop_scan()
        if self.scan_thread:
            self.scan_thread.quit()
            self.scan_thread.wait()
        self._executor.shutdown(wait=False)

    def scan_directory(self, directory: str, scan_type: str = 'full', 
                      max_depth: int = None, excluded_paths: List[str] = None) -> List[Dict]:
        """
        Scan a directory for potential threats using the integrated ScanThread.
        
        Args:
            directory: Directory path to scan
            scan_type: Type of scan ('full' or 'quick')
            max_depth: Maximum depth to scan
            excluded_paths: List of paths to exclude
            
        Returns:
            List of scan results
        """
        try:
            # Configure scan thread
            self.scan_thread.scan_type = scan_type
            self.scan_thread.scan_paths = [directory]
            self.scan_thread.max_depth = max_depth
            self.scan_thread.excluded_paths = excluded_paths or []
            
            # Connect signals
            self.scan_thread.progress_updated.connect(self._update_progress)
            self.scan_thread.threat_found.connect(self._handle_threat)
            self.scan_thread.scan_finished.connect(self._finalize_scan)
            
            # Start scan
            self.scan_thread.start()
            
            # Wait for completion
            while self.scan_thread.isRunning():
                time.sleep(0.1)
            
            return self.scan_thread.threats_found
            
        except Exception as e:
            logger.error(f"Error scanning directory {directory}: {str(e)}")
            return []

    def _quick_scan(self, file_path: str) -> Dict:
        """
        Perform a quick scan of a file using virus database and signatures.
        
        Args:
            file_path: Path to the file
            
        Returns:
            Dictionary containing scan results
        """
        try:
            # Get file info
            file_hash = calculate_file_hash(file_path)
            file_type = get_file_type(file_path)
            file_size = os.path.getsize(file_path)
            
            # Get scan sensitivity level
            sensitivity = self.config.get('scan_sensitivity', 'Medium').lower()
            
            # Check against virus database using hash
            hash_threats = self.virus_db.check_hash(file_hash)
            
            # Initialize threats list with signature threats
            threats = []
            
            # If hash check found something, add it to threats
            if hash_threats and hash_threats.get('infected', False):
                threats.append({
                    'threat_name': hash_threats.get('threat_name', 'Unknown'),
                    'threat_type': hash_threats.get('threat_type', 'Virus'),
                    'threat_level': hash_threats.get('threat_level', 'High'),
                    'description': hash_threats.get('description', 'Malicious file detected')
                })
            
            # Process threats based on sensitivity level
            if threats:
                if sensitivity == 'low':
                    # Only include critical and high threats
                    threats = [t for t in threats 
                             if t.get('threat_level', '').lower() in ['critical', 'high']]
                elif sensitivity == 'medium':
                    # Include critical, high, and medium threats
                    threats = [t for t in threats 
                             if t.get('threat_level', '').lower() in ['critical', 'high', 'medium']]
                # For high sensitivity, include all threats
            
            result = {
                'file': file_path,
                'infected': bool(threats),
                'threats': threats,
                'file_type': file_type,
                'file_size': file_size,
                'file_hash': file_hash,
                'timestamp': datetime.now().isoformat(),
                'scan_sensitivity': sensitivity
            }
            
            return result
            
        except Exception as e:
            error_msg = f"Error performing quick scan: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return {
                'file': file_path,
                'infected': False,
                'threats': [],
                'error': error_msg,
                'timestamp': datetime.now().isoformat()
            }

    def _full_scan(self, file_path: str) -> Dict:
        """
        Perform a full scan of a file with heuristic and behavior analysis.
        
        Args:
            file_path: Path to the file
            
        Returns:
            Dictionary containing scan results
        """
        try:
            # Start with a quick scan
            result = self._quick_scan(file_path)
            sensitivity = self.config.get('scan_sensitivity', 'Medium').lower()
            
            if not result.get('error'):
                # Perform heuristic analysis based on sensitivity using virus_db
                try:
                    # Get file content for heuristic analysis
                    with open(file_path, 'rb') as f:
                        file_content = f.read()
                    
                    # Use virus_db to check for heuristic patterns
                    heuristic_threats = []
                    
                    # Check for suspicious patterns in file content
                    suspicious_patterns = self.virus_db.definitions.get('heuristics', {})
                    for pattern_name, pattern_info in suspicious_patterns.items():
                        if pattern_info.get('pattern', '') in str(file_content):
                            threat = {
                                'threat_name': f'Heuristic.{pattern_name}',
                                'threat_type': 'Heuristic',
                                'threat_level': pattern_info.get('threat_level', 'Medium'),
                                'description': f'Suspicious pattern detected: {pattern_name}'
                            }
                            heuristic_threats.append(threat)
                    
                    # Apply sensitivity filtering
                    if heuristic_threats:
                        if sensitivity == 'low':
                            heuristic_threats = [t for t in heuristic_threats 
                                              if t.get('threat_level', '').lower() in ['critical', 'high']]
                        elif sensitivity == 'medium':
                            heuristic_threats = [t for t in heuristic_threats 
                                              if t.get('threat_level', '').lower() in ['critical', 'high', 'medium']]
                        
                        # Add filtered threats to results
                        result['threats'].extend(heuristic_threats)
                        result['infected'] = bool(result['threats'])
                        
                except Exception as e:
                    logger.warning(f"Error during heuristic analysis of {file_path}: {e}")
                
                # Perform behavior analysis based on sensitivity
                if sensitivity != 'low' and hasattr(self, 'realtime'):
                    try:
                        behavior_threats = self.realtime.analyze_behavior(file_path)
                        if behavior_threats:
                            if sensitivity == 'medium':
                                behavior_threats = [t for t in behavior_threats 
                                                if t.get('risk_level', '').lower() in ['critical', 'high']]
                            
                            result['threats'].extend(behavior_threats)
                            result['infected'] = bool(result['threats'])
                    except Exception as e:
                        logger.warning(f"Error during behavior analysis of {file_path}: {e}")
            
            return result
            
        except Exception as e:
            error_msg = f"Error performing full scan: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return {
                'file': file_path,
                'infected': False,
                'threats': [],
                'error': error_msg,
                'timestamp': datetime.now().isoformat()
            }

    def _should_skip_file(self, file_path: str, excluded_paths: List[str] = None) -> bool:
        """
        Determine if file should be skipped during scanning.
        
        Args:
            file_path: Path to the file
            excluded_paths: Additional paths to exclude
            
        Returns:
            True if file should be skipped, False otherwise
        """
        try:
            # Check excluded paths
            if excluded_paths and any(file_path.startswith(path) for path in excluded_paths):
                return True
                
            # Check file size limit
            if os.path.getsize(file_path) > self.config.max_file_size:
                return True
                
            return False
            
        except Exception as e:
            logger.error(f"Error checking if file should be skipped: {str(e)}")
            return True

    def _get_total_files(self, directory: str, max_depth: int = None) -> int:
        """Get total number of files in directory."""
        total = 0
        for root, _, files in os.walk(directory):
            if max_depth is not None:
                depth = len(os.path.relpath(root, directory).split(os.sep))
                if depth > max_depth:
                    continue
            total += len(files)
        return total

    def _update_stats(self, result: Dict):
        """Update comprehensive scan statistics."""
        with self._scan_lock:
            for threat in result.get('threats', []):
                # Update severity stats
                severity = threat.get('severity', 'unknown')
                self._scan_stats['severity'][severity] += 1
                
                # Update category stats
                category = threat.get('category', 'unknown')
                self._scan_stats['category'][category] += 1
                
                # Update detection type stats
                detection_type = threat.get('detection_type', 'unknown')
                if detection_type == 'signature':
                    self._scan_stats['detections']['signatures'] += 1
                elif detection_type == 'heuristic':
                    self._scan_stats['detections']['heuristics'] += 1
                elif detection_type == 'behavior':
                    self._scan_stats['detections']['behavior'] += 1

    def get_scan_stats(self) -> Dict:
        """
        Get comprehensive scan statistics.
        
        Returns:
            Dictionary containing scan statistics
        """
        return {
            'total_threats': sum(self._scan_stats['severity'].values()),
            'by_severity': dict(self._scan_stats['severity']),
            'by_category': dict(self._scan_stats['category']),
            'files_scanned': self._scan_total_files,
            'progress': self._scan_progress
        }

    def start_realtime_protection(self):
        """Start real-time protection monitoring."""
        if not self._scanning:
            self._scanning = True
            self.realtime.start_monitoring()

    def stop_realtime_protection(self):
        """Stop real-time protection monitoring."""
        self._scanning = False
        self.realtime.stop_monitoring()

    def is_scanning(self) -> bool:
        """Check if scanner is currently scanning."""
        return self._scanning

    def get_progress(self) -> float:
        """Get current scan progress (0-100)."""
        return self._scan_progress
        
    def scan_file(self, file_path: str) -> dict:
        """
        Scan a single file for threats.
        
        Args:
            file_path: Path to the file to scan
            
        Returns:
            dict: Scan results with 'infected' and 'threats' keys
        """
        try:
            if not os.path.exists(file_path):
                logger.warning(f"File not found: {file_path}")
                return {'infected': False, 'threats': []}
                
            # Check file size
            file_size = os.path.getsize(file_path)
            if file_size > self._max_file_size:
                logger.warning(f"File too large to scan: {file_path} ({file_size} bytes)")
                return {'infected': False, 'threats': []}
                
            # Perform a quick scan by default
            result = self._quick_scan(file_path)
            
            # If quick scan finds nothing and auto_clean is enabled, do a full scan
            if not result.get('infected', False) and self.auto_clean:
                logger.debug(f"Performing full scan on {file_path}")
                full_result = self._full_scan(file_path)
                if full_result.get('infected', False):
                    result = full_result
            
            # Update statistics
            if result.get('infected', False):
                self._update_stats(result)
                
            return result
            
        except Exception as e:
            logger.error(f"Error scanning file {file_path}: {str(e)}")
            return {
                'infected': False,
                'threats': [],
                'error': str(e)
            }
