"""
Quarantine manager for handling quarantined files.
"""
import os
import shutil
import json
import hashlib
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

class QuarantineManager:
    """Manages quarantined files and their metadata."""
    
    def __init__(self, quarantine_dir: str = None):
        """Initialize the quarantine manager.
        
        Args:
            quarantine_dir: Directory to store quarantined files
        """
        self.quarantine_dir = quarantine_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
            'quarantine'
        )
        self.metadata_file = os.path.join(self.quarantine_dir, 'metadata.json')
        self.metadata = {}
        
        # Create quarantine directory if it doesn't exist
        os.makedirs(self.quarantine_dir, exist_ok=True)
        
        # Load existing metadata
        self._load_metadata()
    
    def _load_metadata(self) -> None:
        """Load metadata from the metadata file."""
        try:
            if os.path.exists(self.metadata_file):
                with open(self.metadata_file, 'r') as f:
                    self.metadata = json.load(f)
        except Exception as e:
            logger.error(f"Error loading quarantine metadata: {e}")
            self.metadata = {}
    
    def _save_metadata(self) -> None:
        """Save metadata to the metadata file."""
        try:
            with open(self.metadata_file, 'w') as f:
                json.dump(self.metadata, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving quarantine metadata: {e}")
    
    def _generate_quarantine_id(self, file_path: str) -> str:
        """Generate a unique ID for a quarantined file."""
        timestamp = int(datetime.now().timestamp())
        return f"{timestamp}_{hashlib.md5(file_path.encode()).hexdigest()[:8]}"
    
    def quarantine_file(self, file_path: str, threat_name: str = "Unknown") -> Tuple[bool, str]:
        """Move a file to quarantine.
        
        Args:
            file_path: Path to the file to quarantine
            threat_name: Name of the detected threat
            
        Returns:
            Tuple of (success, message)
        """
        if not os.path.isfile(file_path):
            return False, f"File not found: {file_path}"
            
        try:
            # Generate quarantine ID and target path
            qid = self._generate_quarantine_id(file_path)
            target_dir = os.path.join(self.quarantine_dir, qid)
            os.makedirs(target_dir, exist_ok=True)
            
            # Get file info
            file_name = os.path.basename(file_path)
            target_path = os.path.join(target_dir, file_name)
            
            # Move file to quarantine
            shutil.move(file_path, target_path)
            
            # Calculate hashes
            file_hash = self._calculate_file_hash(target_path)
            
            # Store metadata
            self.metadata[qid] = {
                'original_path': file_path,
                'quarantined_path': target_path,
                'file_name': file_name,
                'file_size': os.path.getsize(target_path),
                'file_hash': file_hash,
                'threat_name': threat_name,
                'quarantine_date': datetime.now().isoformat(),
                'restored': False
            }
            
            self._save_metadata()
            return True, f"Successfully quarantined {file_name}"
            
        except Exception as e:
            logger.error(f"Error quarantining file {file_path}: {e}")
            return False, f"Error quarantining file: {str(e)}"
    
    def restore_file(self, qid: str, target_path: str = None) -> Tuple[bool, str]:
        """Restore a file from quarantine.
        
        Args:
            qid: Quarantine ID of the file to restore
            target_path: Path to restore the file to (defaults to original path)
            
        Returns:
            Tuple of (success, message)
        """
        if qid not in self.metadata:
            return False, f"No quarantined file with ID {qid}"
            
        if self.metadata[qid].get('restored', False):
            return False, "File has already been restored"
            
        try:
            item = self.metadata[qid]
            source_path = item['quarantined_path']
            restore_path = target_path or item['original_path']
            
            # Create target directory if it doesn't exist
            os.makedirs(os.path.dirname(restore_path), exist_ok=True)
            
            # Move file back to original location
            shutil.move(source_path, restore_path)
            
            # Update metadata
            self.metadata[qid]['restored'] = True
            self.metadata[qid]['restore_date'] = datetime.now().isoformat()
            self.metadata[qid]['restore_path'] = restore_path
            self._save_metadata()
            
            # Clean up quarantine directory
            q_dir = os.path.dirname(source_path)
            if os.path.exists(q_dir):
                os.rmdir(q_dir)
                
            return True, f"Successfully restored to {restore_path}"
            
        except Exception as e:
            logger.error(f"Error restoring file {qid}: {e}")
            return False, f"Error restoring file: {str(e)}"
    
    def delete_file(self, qid: str) -> Tuple[bool, str]:
        """Permanently delete a quarantined file.
        
        Args:
            qid: Quarantine ID of the file to delete
            
        Returns:
            Tuple of (success, message)
        """
        if qid not in self.metadata:
            return False, f"No quarantined file with ID {qid}"
            
        try:
            item = self.metadata[qid]
            q_path = item['quarantined_path']
            
            # Delete the file
            if os.path.isfile(q_path):
                os.remove(q_path)
                
                # Delete parent directory if empty
                q_dir = os.path.dirname(q_path)
                if os.path.exists(q_dir):
                    try:
                        os.rmdir(q_dir)
                    except OSError:
                        pass  # Directory not empty, which is fine
            
            # Update metadata
            self.metadata[qid]['deleted'] = True
            self.metadata[qid]['delete_date'] = datetime.now().isoformat()
            self._save_metadata()
            
            return True, "File permanently deleted"
            
        except Exception as e:
            logger.error(f"Error deleting quarantined file {qid}: {e}")
            return False, f"Error deleting file: {str(e)}"
    
    def get_quarantined_items(self) -> List[Dict]:
        """Get a list of all quarantined items.
        
        Returns:
            List of dictionaries containing item metadata
        """
        return [
            {'qid': qid, **item}
            for qid, item in self.metadata.items()
            if not item.get('deleted', False) and not item.get('restored', False)
        ]
    
    def _calculate_file_hash(self, file_path: str, algorithm: str = 'sha256') -> str:
        """Calculate the hash of a file.
        
        Args:
            file_path: Path to the file
            algorithm: Hash algorithm to use (default: sha256)
            
        Returns:
            Hex digest of the file hash
        """
        hash_func = hashlib.new(algorithm)
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                hash_func.update(chunk)
        return hash_func.hexdigest()

# Singleton instance
quarantine_manager = QuarantineManager()
