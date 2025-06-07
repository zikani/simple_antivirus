"""
Virus definition database for SecureShield Antivirus.

This module provides a unified system for managing virus definitions and signatures.
It supports multiple detection methods including signatures, heuristics, and behavior patterns.
"""

import os
import json
import hashlib
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Set, Any
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from enum import Enum
from dataclasses import dataclass

# Set up logging
logger = logging.getLogger(__name__)

class SignatureType(Enum):
    """Types of virus signatures."""
    PATTERN = 'pattern'
    BEHAVIOR = 'behavior'
    HASH = 'hash'
    HEURISTIC = 'heuristic'

@dataclass
class Signature:
    """Class representing a virus signature."""
    name: str
    signature_type: SignatureType
    pattern: str
    description: str
    threat_level: str
    created_at: str
    last_updated: str
    metadata: Dict[str, Any]

    def to_dict(self) -> Dict:
        return {
            'name': self.name,
            'type': self.signature_type.value,
            'pattern': self.pattern,
            'description': self.description,
            'threat_level': self.threat_level,
            'created_at': self.created_at,
            'last_updated': self.last_updated,
            'metadata': self.metadata
        }

class VirusDatabase:
    """
    Unified virus definition and signature database for SecureShield Antivirus.
    
    This class is the single source of truth for all virus definitions and signatures.
    It manages all aspects of threat detection and signature updates.
    
    Features:
    - Centralized signature management
    - Signature-based detection
    - Heuristic analysis
    - Behavior pattern detection
    - File pattern detection
    - Unified database updates
    - Threat categorization
    - Multi-threaded scanning
    - Real-time signature updates
    """
    
    def __init__(self, db_path: str = None, max_workers: int = 4):
        """
        Initialize the virus database.
        
        Args:
            db_path: Path to the database file. If None, uses default location.
            max_workers: Maximum number of worker threads for scanning
        """
        self.db_path = db_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'app',
            'data',
            'virus_definitions.json'
        )
        self.max_workers = max_workers
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        
        # Initialize synchronization
        self._lock = threading.Lock()
        self._last_update_check = None
        self._update_interval = 24 * 60 * 60  # 24 hours
        
        # Initialize database structures
        self.definitions = {
            'version': '1.0.0',
            'last_updated': None,
            'signatures': {},  # Dictionary of Signature objects
            'checksums': {},   # Dictionary of hash signatures
            'heuristics': {},  # Dictionary of heuristic patterns
            'hash_signatures': {},  # Dictionary of file hashes to threat info
            'behavior_patterns': {},  # Dictionary of behavior patterns
            'file_patterns': {}  # Dictionary of file patterns
        }
        
        # Initialize and load database
        self._initialize_database()
        
        # Start update checker thread (only once)
        self._start_update_checker()
    
    def load_database(self) -> bool:
        """
        Load the virus definitions from the database file.
        
        Returns:
            bool: True if loaded successfully, False otherwise
        """
        try:
            if os.path.exists(self.db_path):
                with open(self.db_path, 'r') as f:
                    self.definitions = json.load(f)
                    self.definitions['last_updated'] = datetime.now().isoformat()
                    logger.info(f"Loaded virus database version {self.definitions['version']}")
                    return True
            return False
        except Exception as e:
            logger.error(f"Error loading virus database: {str(e)}")
            return False

    def _initialize_database(self):
        """Initialize the database from file."""
        try:
            # Create data directory if it doesn't exist
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            if os.path.exists(self.db_path):
                with open(self.db_path, 'r') as f:
                    data = json.load(f)
                    # Update version and last_updated
                    self.definitions['version'] = data.get('version', '1.0.0')
                    self.definitions['last_updated'] = datetime.now().isoformat()
                    
                    # Load signatures
                    if 'signatures' in data:
                        self.definitions['signatures'] = {
                            name: Signature(
                                name=name,
                                signature_type=SignatureType(sig.get('type', 'pattern')),
                                pattern=sig.get('pattern', ''),
                                description=sig.get('description', ''),
                                threat_level=sig.get('threat_level', 'medium'),
                                created_at=sig.get('created_at', datetime.now().isoformat()),
                                last_updated=datetime.now().isoformat(),
                                metadata=sig.get('metadata', {})
                            ).to_dict()
                            for name, sig in data['signatures'].items()
                        }
                    
                    # Load heuristics
                    if 'heuristics' in data:
                        self.definitions['heuristics'] = data['heuristics']
                    
                    # Load behavior patterns
                    if 'behavior_patterns' in data:
                        self.definitions['behavior_patterns'] = data['behavior_patterns']
                    
                    # Load file patterns
                    if 'file_patterns' in data:
                        self.definitions['file_patterns'] = data['file_patterns']
                    
                    logger.info(f"Loaded virus database version {self.definitions['version']}")
            else:
                # Create initial database
                self.definitions['last_updated'] = datetime.now().isoformat()
                self._save_database()
        except Exception as e:
            logger.error(f"Error initializing database: {str(e)}")
            raise
    
    def _start_update_checker(self):
        """Start background thread to check for signature updates."""
        def update_checker():
            while True:
                try:
                    if self._should_check_for_updates():
                        self.update_signatures()
                    import time
                    time.sleep(60)  # Check every minute
                except Exception as e:
                    logger.error(f"Error in update checker: {str(e)}")
                    import time
                    time.sleep(600)  # Wait longer on error

        thread = threading.Thread(target=update_checker, daemon=True)
        thread.start()

    def _should_check_for_updates(self) -> bool:
        """Determine if we should check for signature updates."""
        if not self._last_update_check:
            return True
            
        now = datetime.now()
        time_since_last_check = (now - self._last_update_check).total_seconds()
        return time_since_last_check >= self._update_interval

    def update_signatures(self) -> bool:
        """
        Check for and apply signature updates.
        Convenience method that uses update_database_from_source.
        
        Returns:
            bool: True if update was successful, False otherwise
        """
        update_result = self.update_database_from_source()
        if update_result['success']:
            logger.info(update_result['message'])
            return True
        else:
            logger.error(update_result['error'])
            return False
    
    def _save_database(self):
        """Save the database to file."""
        try:
            with open(self.db_path, 'w') as f:
                json.dump(self.definitions, f, indent=2)
            self.definitions['last_updated'] = datetime.now().isoformat()
            return True
        except Exception as e:
            logger.error(f"Error saving database: {str(e)}")
            return False
    
    def add_signature(self, signature: Signature) -> bool:
        """
        Add a new signature to the database.
        
        Args:
            signature: Signature object to add
            
        Returns:
            bool: True if signature was added, False otherwise
        """
        try:
            if not signature.name or not signature.pattern:
                logger.warning("Cannot add signature: name and pattern are required")
                return False
                
            with self._lock:
                if signature.name in self.definitions['signatures']:
                    logger.warning(f"Signature '{signature.name}' already exists, updating")
                    
                self.definitions['signatures'][signature.name] = signature.to_dict()
                return self._save_database()
        except Exception as e:
            logger.error(f"Error adding signature: {str(e)}")
            return False

    def _check_heuristic_signature(self, sig_name: str, sig_data: Dict, content: bytes) -> bool:
        """
        Check heuristic-based signature.
        
        Args:
            sig_name: Name of the signature
            sig_data: Signature data dictionary
            content: File content as bytes
            
        Returns:
            bool: True if heuristic matches, False otherwise
        """
        try:
            # Get heuristic rules from signature data
            rules = sig_data.get('rules', [])
            
            # Check each rule
            for rule in rules:
                rule_type = rule.get('type')
                if rule_type == 'entropy':
                    entropy = self.calculate_entropy(content)
                    if entropy > rule.get('threshold', 7.5):
                        return True
                elif rule_type == 'pattern':
                    pattern = rule.get('pattern')
                    if pattern and pattern.encode() in content:
                        return True
                elif rule_type == 'size':
                    size = len(content)
                    min_size = rule.get('min_size')
                    max_size = rule.get('max_size')
                    if min_size and size < min_size:
                        return True
                    if max_size and size > max_size:
                        return True
                elif rule_type == 'imports':
                    # Check for suspicious imports
                    imports = rule.get('imports', [])
                    if imports:
                        # Convert content to string for import analysis
                        try:
                            content_str = content.decode('utf-8', errors='ignore')
                            for imp in imports:
                                if imp in content_str:
                                    return True
                        except:
                            pass
                elif rule_type == 'api_calls':
                    # Check for suspicious API calls
                    api_calls = rule.get('api_calls', [])
                    if api_calls:
                        # Convert content to string for API call analysis
                        try:
                            content_str = content.decode('utf-8', errors='ignore')
                            for api in api_calls:
                                if api in content_str:
                                    return True
                        except:
                            pass
            
            return False
            
        except Exception as e:
            logger.error(f"Error checking heuristic signature {sig_name}: {str(e)}")
            return False

    def _check_behavior_signature(self, sig_name: str, sig_data: Dict, file_path: str) -> bool:
        """
        Check behavior-based signature.
        
        Args:
            sig_name: Name of the signature
            sig_data: Signature data dictionary
            file_path: Path to the file being checked
            
        Returns:
            bool: True if behavior matches, False otherwise
        """
        try:
            # Get behavior rules from signature data
            rules = sig_data.get('rules', [])
            
            # Check each rule
            for rule in rules:
                rule_type = rule.get('type')
                if rule_type == 'file_access':
                    # Check for suspicious file access patterns
                    patterns = rule.get('patterns', [])
                    if patterns:
                        for pattern in patterns:
                            if pattern in file_path:
                                return True
                elif rule_type == 'network':
                    # Check for network-related behavior
                    # This would typically involve monitoring network activity
                    # For now, we'll check for network-related file names
                    network_patterns = ['\\network\\', '\\http\\', '\\ftp\\']
                    if any(pattern in file_path.lower() for pattern in network_patterns):
                        return True
                elif rule_type == 'registry':
                    # Check for registry-related behavior
                    # This would typically involve monitoring registry access
                    # For now, we'll check for registry-related file names
                    registry_patterns = ['\\registry\\', '\\regedit\\', '\\regasm\\']
                    if any(pattern in file_path.lower() for pattern in registry_patterns):
                        return True
                elif rule_type == 'process':
                    # Check for suspicious process behavior
                    process_patterns = rule.get('process_patterns', [])
                    if process_patterns:
                        # Get process name from file path
                        process_name = os.path.basename(file_path)
                        if any(pattern in process_name.lower() for pattern in process_patterns):
                            return True
            
            return False
            
        except Exception as e:
            logger.error(f"Error checking behavior signature {sig_name}: {str(e)}")
            return False

    def _check_file_patterns(self, file_path: str) -> List[Dict]:
        """
        Check file patterns for a file.
        
        Args:
            file_path: Path to the file to check
            
        Returns:
            List of file pattern-based threats
        """
        try:
            threats = []
            
            # Check file extension patterns
            file_ext = os.path.splitext(file_path)[1].lower()
            for pattern_name, pattern_data in self.definitions['file_patterns'].items():
                if 'extensions' in pattern_data and file_ext in pattern_data['extensions']:
                    threats.append({
                        'name': f"FilePattern_{pattern_name}",
                        'type': 'file_pattern',
                        'description': pattern_data.get('description', 'Suspicious file extension'),
                        'severity': pattern_data.get('severity', 'medium'),
                        'category': pattern_data.get('category', 'suspicious'),
                        'detection_type': 'pattern'
                    })
            
            # Check file size patterns
            try:
                file_size = os.path.getsize(file_path)
                for pattern_name, pattern_data in self.definitions['file_patterns'].items():
                    if 'size' in pattern_data:
                        min_size = pattern_data['size'].get('min')
                        max_size = pattern_data['size'].get('max')
                        if (min_size is not None and file_size < min_size) or \
                           (max_size is not None and file_size > max_size):
                            threats.append({
                                'name': f"FileSize_{pattern_name}",
                                'type': 'file_size',
                                'description': pattern_data.get('description', 'Suspicious file size'),
                                'severity': pattern_data.get('severity', 'medium'),
                                'category': pattern_data.get('category', 'suspicious'),
                                'detection_type': 'pattern'
                            })
            except:
                pass
            
            return threats
            
        except Exception as e:
            logger.error(f"Error checking file patterns for {file_path}: {str(e)}")
            return []

    def _apply_heuristic_rules(self, file_path: str, file_hashes: Dict[str, str]) -> List[dict]:
        """Apply heuristic rules to detect suspicious files.
        
        Args:
            file_path: Path to the file
            file_hashes: Dictionary of file hashes
            
        Returns:
            List[dict]: List of detections
        """
        detections = []
        
        # Example heuristic: Check file extension vs actual content type
        # This is a simplified example - real heuristics would be more sophisticated
        
        # Get file size
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            file_size = 0
        
        # Check for suspicious file sizes
        if file_size == 0:
            detections.append({
                'type': 'heuristic',
                'name': 'Empty File',
                'threat_level': 'low',
                'description': 'File is empty, which could be suspicious'
            })
            
        # Check for executable files with double extensions
        if len(os.path.basename(file_path).split('.')) > 2:
            detections.append({
                'type': 'heuristic',
                'name': 'Suspicious Filename',
                'threat_level': 'medium',
                'description': 'File has multiple extensions, which could indicate an attempt to hide the true file type'
            })
        
        return detections
    
    def get_database_info(self) -> dict:
        """Get information about the virus database.
        
        Returns:
            dict: Database information
        """
        return {
            'version': self.definitions.get('version', '1.0.0'),
            'last_updated': self.definitions.get('last_updated'),
            'signature_count': len(self.definitions.get('signatures', {})),
            'heuristic_rule_count': len(self.definitions.get('heuristics', {})),
            'checksum_count': sum(len(v) for v in self.definitions.get('checksums', {}).values())
        }
    
    def update_database(self, update_data: dict) -> bool:
        """Update the virus database with new definitions.
        
        Args:
            update_data: Dictionary containing update data
            
        Returns:
            bool: True if update was successful, False otherwise
        """
        try:
            # Validate update data
            if not isinstance(update_data, dict):
                logger.error("Invalid update data format")
                return False
                
            # Merge signatures
            if 'signatures' in update_data:
                for sig_id, sig in update_data['signatures'].items():
                    if sig_id not in self.definitions['signatures']:
                        self.definitions['signatures'][sig_id] = sig
                        
                        # Update checksum index if needed
                        if sig['type'] in ['md5', 'sha1', 'sha256']:
                            if sig['type'] not in self.definitions['checksums']:
                                self.definitions['checksums'][sig['type']] = {}
                            self.definitions['checksums'][sig['type']][sig['signature']] = sig_id
            
            # Merge heuristics
            if 'heuristics' in update_data:
                for rule_id, rule in update_data['heuristics'].items():
                    if rule_id not in self.definitions['heuristics']:
                        self.definitions['heuristics'][rule_id] = rule
            
            # Update version and timestamp
            if 'version' in update_data:
                self.definitions['version'] = update_data['version']
            
            self.definitions['last_updated'] = datetime.utcnow().isoformat()
            
            return self._save_database()
            
        except Exception as e:
            logger.error(f"Error updating virus database: {e}")
            return False
    
    def get_signature_stats(self) -> Dict[str, Any]:
        """Get statistics about the signature database."""
        stats = {
            'total_signatures': len(self.definitions['signatures']),
            'by_type': {},
            'threat_levels': {},
            'last_updated': self.definitions['last_updated'],
            'version': self.definitions['version']
        }
        
        for sig in self.definitions['signatures'].values():
            sig_type = sig['type']
            threat_level = sig['threat_level']
            
            if sig_type not in stats['by_type']:
                stats['by_type'][sig_type] = 0
            stats['by_type'][sig_type] += 1
            
            if threat_level not in stats['threat_levels']:
                stats['threat_levels'][threat_level] = 0
            stats['threat_levels'][threat_level] += 1
        
        return stats

    def check_signature(self, file_content: bytes, file_path: str) -> List[Dict]:
        """
        Comprehensive signature check for file content.
        
        Args:
            file_content: Raw file content to check
            file_path: Path to the file (for metadata checks)
            
        Returns:
            List of detected threats
        """
        threats = []
        
        # Check file hashes
        file_hash = hashlib.sha256(file_content).hexdigest()
        if file_hash in self.definitions.get('checksums', {}).get('sha256', {}):
            sig_id = self.definitions['checksums']['sha256'][file_hash]
            sig = self.definitions['signatures'][sig_id]
            threats.append({
                'type': 'signature',
                'name': sig['name'],
                'description': sig['description'],
                'severity': sig['threat_level'],
                'category': 'malware',
                'detection_type': 'signature'
            })
        
        # Check pattern signatures
        for sig_name, sig in self.definitions['signatures'].items():
            if sig['type'] == 'pattern':
                pattern = sig['pattern'].encode()
                if pattern in file_content:
                    threats.append({
                        'type': 'signature',
                        'name': sig['name'],
                        'description': sig['description'],
                        'severity': sig['threat_level'],
                        'category': 'malware',
                        'detection_type': 'signature'
                    })
        
        # Check heuristic signatures
        heuristic_threats = self._apply_heuristic_rules(file_path, {'sha256': file_hash})
        if heuristic_threats:
            threats.extend(heuristic_threats)
        
        # Check behavior signatures
        behavior_threats = self._check_behavior_patterns(file_path)
        if behavior_threats:
            threats.extend(behavior_threats)
        
        return threats

    def _check_behavior_patterns(self, file_path: str) -> List[Dict]:
        """Check behavior patterns for a file."""
        threats = []
        for pattern_name, pattern in self.definitions.get('behavior_patterns', {}).items():
            try:
                if self._check_behavior_signature(pattern_name, pattern, file_path):
                    threats.append({
                        'type': 'behavior',
                        'name': pattern_name,
                        'description': pattern.get('description', 'Suspicious behavior detected'),
                        'severity': pattern.get('threat_level', 'medium'),
                        'category': 'behavioral',
                        'detection_type': 'behavior'
                    })
            except Exception as e:
                logger.error(f"Error checking behavior pattern {pattern_name}: {str(e)}")
        return threats

    def update_database_from_source(self, source_url: str = None) -> Dict[str, Any]:
        """
        Unified method to update the virus database from a remote source.
        
        Args:
            source_url: Optional URL to download updates from. If None, uses default update server.
            
        Returns:
            Dict containing update results with the following fields:
            - success: bool indicating if update was successful
            - signature_count: number of signatures after update
            - message: status message
            - error: error message if any
            - database_version: current database version after update
            - last_updated: timestamp of last update
        """
        try:
            self._last_update_check = datetime.now()
            
            # Download updates from server
            try:
                # Allow custom update source
                if source_url:
                    import requests
                    response = requests.get(source_url, timeout=(5, 30))
                    response.raise_for_status()
                    update_data = response.json()
                else:
                    # Get update data from default server
                    update_data = self._download_updates()
                
            except (ConnectionError, TimeoutError) as e:
                return {
                    'success': False,
                    'error': str(e),
                    'retry_after': 3600  # Suggest retry after 1 hour
                }
            except Exception as e:
                logger.error(f"Error downloading updates: {str(e)}")
                return {
                    'success': False,
                    'error': f"Update download failed: {str(e)}",
                    'retry_after': 7200  # Suggest retry after 2 hours
                }
            
            # Validate update data before applying
            if not self._validate_update_data(update_data):
                return {
                    'success': False,
                    'error': "Invalid update data received",
                    'retry_after': 86400  # Suggest retry after 24 hours
                }
            
            # Compare versions
            current_version = self.definitions.get('version', '1.0.0')
            new_version = update_data.get('version', '0.0.0')
            
            if self._compare_versions(current_version, new_version) >= 0:
                return {
                    'success': True,
                    'message': "Database is already up to date",
                    'database_version': current_version,
                    'last_updated': self.definitions.get('last_updated'),
                    'signature_count': len(self.definitions.get('signatures', {}))
                }
            
            # Apply the update atomically
            with self._lock:
                if not self.update_database(update_data):
                    return {
                        'success': False,
                        'error': "Failed to apply database update",
                        'retry_after': 1800  # Suggest retry after 30 minutes
                    }
            
            # Get updated stats
            stats = self.get_database_info()
            
            return {
                'success': True,
                'signature_count': stats['signature_count'],
                'message': f"Successfully updated database from version {current_version} to {new_version}",
                'database_version': stats['version'],
                'last_updated': stats['last_updated']
            }
            
        except Exception as e:
            error_msg = f"Error updating database: {str(e)}"
            logger.error(error_msg)
            return {
                'success': False,
                'error': error_msg,
                'retry_after': 3600  # Suggest retry after 1 hour
            }
            
    def _validate_update_data(self, update_data: Dict) -> bool:
        """
        Validate update data before applying it.
        
        Args:
            update_data: Dictionary containing update data
            
        Returns:
            bool: True if data is valid, False otherwise
        """
        try:
            required_fields = ['version', 'signatures']
            if not all(field in update_data for field in required_fields):
                logger.error("Missing required fields in update data")
                return False
                
            # Validate version format
            if not isinstance(update_data['version'], str) or not update_data['version'].count('.') >= 1:
                logger.error("Invalid version format in update data")
                return False
                
            # Validate signatures
            if not isinstance(update_data['signatures'], dict):
                logger.error("Invalid signatures format in update data")
                return False
                
            for sig_id, sig in update_data['signatures'].items():
                required_sig_fields = ['name', 'signature', 'type', 'threat_level']
                if not all(field in sig for field in required_sig_fields):
                    logger.error(f"Missing required fields in signature {sig_id}")
                    return False
            
            return True
            
        except Exception as e:
            logger.error(f"Error validating update data: {str(e)}")
            return False
            
    def check_hash(self, file_hash: str) -> Dict:
        """
        Check if a file hash matches any known virus signatures.
        
        Args:
            file_hash: The hash of the file to check (MD5, SHA1, or SHA256)
            
        Returns:
            Dict containing threat information if found, empty dict otherwise
        """
        if not file_hash:
            return {}
            
        # Convert to lowercase for case-insensitive comparison
        file_hash = file_hash.lower()
        
        with self._lock:
            # Check in hash signatures
            for sig_hash, threat_info in self.definitions.get('hash_signatures', {}).items():
                if file_hash == sig_hash.lower():
                    return {
                        'infected': True,
                        'threat_name': threat_info.get('name', 'Unknown'),
                        'threat_type': threat_info.get('type', 'Virus'),
                        'threat_level': threat_info.get('threat_level', 'High'),
                        'description': threat_info.get('description', 'Malicious file detected')
                    }
            
            # Also check in checksums
            for sig_name, sig_data in self.definitions.get('checksums', {}).items():
                if file_hash == sig_data.get('hash', '').lower():
                    return {
                        'infected': True,
                        'threat_name': sig_name,
                        'threat_type': sig_data.get('type', 'Virus'),
                        'threat_level': sig_data.get('threat_level', 'High'),
                        'description': sig_data.get('description', 'Malicious file checksum match')
                    }
        
        return {}

    def _download_updates(self) -> Dict:
        """
        Download updates from the update server.
        
        Returns:
            Dict containing the update data
        
        Raises:
            ConnectionError: If unable to connect to update server
            TimeoutError: If the server request times out
        """
        import requests
        from urllib3.util.retry import Retry
        from requests.adapters import HTTPAdapter
        import json
        
        # Configure session with retry strategy
        session = requests.Session()
        retries = Retry(
            total=3,  # number of retries
            backoff_factor=1,  # wait 1, 2, 4 seconds between retries
            status_forcelist=[500, 502, 503, 504]  # retry on these HTTP status codes
        )
        session.mount('https://', HTTPAdapter(max_retries=retries))
        
        try:
            # TODO: Replace with actual update server URL
            update_url = "https://updates.secureshield-antivirus.com/v1/definitions"
            
            # Send request with timeout
            response = session.get(update_url, timeout=(5, 30))  # (connect timeout, read timeout)
            response.raise_for_status()
            
            update_data = response.json()
            
            # Basic validation of response
            required_fields = ['version', 'signatures', 'heuristics', 'behavior_patterns', 'file_patterns']
            if not all(field in update_data for field in required_fields):
                raise ValueError("Invalid update data format")
            
            return update_data
            
        except requests.ConnectionError as e:
            logger.error(f"Failed to connect to update server: {e}")
            raise ConnectionError("Unable to reach update server. Please check your internet connection.") from e
            
        except requests.Timeout as e:
            logger.error(f"Update server request timed out: {e}")
            raise TimeoutError("Update server request timed out. Please try again later.") from e
            
        except requests.RequestException as e:
            logger.error(f"Error downloading updates: {e}")
            raise ConnectionError(f"Failed to download updates: {str(e)}") from e
            
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Invalid update data received: {e}")
            raise ValueError(f"Invalid update data received from server: {str(e)}") from e
            
        except Exception as e:
            logger.error(f"Unexpected error during update download: {e}")
            raise
def create_sample_database() -> VirusDatabase:
    """Create a new virus database with sample definitions for testing.
    
    Returns:
        VirusDatabase: Initialized database with sample data
    """
    db = VirusDatabase()
    
    # Add some sample signatures (these are just examples, not real signatures)
    sample_signatures = [
        {
            'name': 'EICAR-Test-File',
            'signature': 'X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
            'signature_type': 'pattern',
            'threat_level': 'low',
            'description': 'EICAR test file (harmless test pattern)'
        },
        {
            'name': 'Example.Malware.MD5',
            'signature': 'd41d8cd98f00b204e9800998ecf8427e',  # This is MD5 of an empty string
            'signature_type': 'md5',
            'threat_level': 'high',
            'description': 'Example malware detected by MD5 checksum'
        },
        {
            'name': 'Example.Malware.SHA1',
            'signature': 'da39a3ee5e6b4b0d3255bfef95601890afd80709',  # SHA1 of an empty string
            'signature_type': 'sha1',
            'threat_level': 'high',
            'description': 'Example malware detected by SHA1 checksum'
        }
    ]
    
    for sig in sample_signatures:
        db.add_signature(**sig)
    
    # Add a sample heuristic rule
    db.add_heuristic_rule(
        name='Suspicious.DoubleExtension',
        rule={
            'description': 'Detects files with double extensions',
            'conditions': [
                {
                    'field': 'filename',
                    'operator': 'regex',
                    'value': r'\\.[^.]+\\.[^.]+$'
                },
                {
                    'field': 'extension',
                    'operator': 'in',
                    'value': ['exe', 'dll', 'bat', 'cmd', 'ps1', 'vbs', 'js']
                }
            ]
        },
        description='Detects potentially malicious files with double extensions'
    )
    
    return db


if __name__ == "__main__":
    # Create a sample database if run directly
    db = create_sample_database()
    print("Sample virus database created successfully!")
    print(f"Database path: {db.db_path}")
    print(f"Database info: {db.get_database_info()}")
