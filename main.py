#!/usr/bin/env python3
"""
Simple Antivirus - A basic antivirus scanner written in Python
"""

import os
import sys
import logging
import argparse
from typing import List, Optional, Dict, Any
from pathlib import Path

# Add the project root to the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.core.scanner import FileScanner
from app.core.signatures import signature_db
from app.core.utils import (
    get_system_info,
    is_admin,
    scan_directory,
    ensure_directory_exists,
    get_running_processes,
    calculate_file_hash
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join('logs', 'antivirus.log')),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class SimpleAntivirus:
    """Main application class for the Simple Antivirus."""
    
    def __init__(self):
        """Initialize the antivirus application."""
        self.scanner = FileScanner()
        self.signature_db = signature_db
        self.system_info = get_system_info()
        
        # Create necessary directories
        self._setup_directories()
    
    def _setup_directories(self) -> None:
        """Create necessary directories for the application."""
        # Ensure logs directory exists
        ensure_directory_exists('logs')
        base_dir = os.path.dirname(os.path.abspath(__file__))
        dirs = [
            os.path.join(base_dir, 'data'),
            os.path.join(base_dir, 'data', 'quarantine'),
            os.path.join(base_dir, 'data', 'logs'),
            os.path.join(base_dir, 'data', 'signatures'),
        ]
        
        for directory in dirs:
            ensure_directory_exists(directory)
    
    def scan_path(self, path: str) -> Dict[str, Any]:
        """
        Scan a file or directory.
        
        Args:
            path: Path to scan (file or directory)
            
        Returns:
            Dictionary containing scan results
        """
        if not os.path.exists(path):
            return {'error': f'Path does not exist: {path}'}
            
        results = {
            'path': path,
            'is_file': os.path.isfile(path),
            'is_directory': os.path.isdir(path),
            'scans': [],
            'threats_found': 0,
            'files_scanned': 0,
            'scan_time': None
        }
        
        try:
            import time
            start_time = time.time()
            
            if os.path.isfile(path):
                # Scan single file
                scan_result = self.scanner.scan_file(path)
                results['scans'].append(scan_result)
                results['files_scanned'] = 1
                
                # Check against signature database
                is_infected, matches = self.signature_db.check_file(path)
                if is_infected:
                    results['threats_found'] += 1
                    results['signature_matches'] = matches
                    
            else:
                # Scan directory
                for root, _, files in os.walk(path):
                    for file in files:
                        file_path = os.path.join(root, file)
                        try:
                            scan_result = self.scanner.scan_file(file_path)
                            results['scans'].append(scan_result)
                            results['files_scanned'] += 1
                            
                            # Check against signature database
                            is_infected, matches = self.signature_db.check_file(file_path)
                            if is_infected:
                                results['threats_found'] += 1
                                if 'signature_matches' not in results:
                                    results['signature_matches'] = []
                                results['signature_matches'].extend(matches)
                                
                        except Exception as e:
                            logger.error(f"Error scanning {file_path}: {str(e)}")
                            continue
            
            results['scan_time'] = time.time() - start_time
            
        except Exception as e:
            logger.error(f"Error during scan: {str(e)}")
            results['error'] = str(e)
            
        return results
    
    def update_signatures(self) -> Dict[str, Any]:
        """
        Update virus signatures from the remote server.
        
        Returns:
            Dictionary containing update results
        """
        return self.virus_db.update_database_from_source()
    
    def quarantine_file(self, file_path: str) -> Dict[str, Any]:
        """
        Move a file to quarantine.
        
        Args:
            file_path: Path to the file to quarantine
            
        Returns:
            Dictionary containing quarantine results
        """
        try:
            if not os.path.exists(file_path):
                return {'success': False, 'error': 'File does not exist'}
                
            # Create quarantine directory if it doesn't exist
            base_dir = os.path.dirname(os.path.abspath(__file__))
            quarantine_dir = os.path.join(base_dir, 'data', 'quarantine')
            ensure_directory_exists(quarantine_dir)
            
            # Generate a unique filename for the quarantined file
            import uuid
            file_name = os.path.basename(file_path)
            quarantine_path = os.path.join(
                quarantine_dir,
                f"{uuid.uuid4()}_{file_name}"
            )
            
            # Move the file to quarantine
            import shutil
            shutil.move(file_path, quarantine_path)
            
            # Log the quarantine action
            logger.warning(f"Quarantined file: {file_path} -> {quarantine_path}")
            
            return {
                'success': True,
                'original_path': file_path,
                'quarantine_path': quarantine_path,
                'message': 'File quarantined successfully'
            }
            
        except Exception as e:
            error_msg = f"Error quarantining file {file_path}: {str(e)}"
            logger.error(error_msg)
            return {
                'success': False,
                'error': error_msg
            }

def parse_arguments():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(description='Simple Antivirus Scanner')
    
    parser.add_argument(
        'path',
        nargs='?',
        default=None,
        help='Path to scan (file or directory)'
    )
    
    parser.add_argument(
        '--update',
        action='store_true',
        help='Update virus signatures'
    )
    
    parser.add_argument(
        '--quarantine',
        metavar='FILE',
        help='Quarantine the specified file'
    )
    
    parser.add_argument(
        '--version',
        action='store_true',
        help='Show version information'
    )
    
    return parser.parse_args()

def main():
    """Main entry point for the antivirus application."""
    args = parse_arguments()
    
    # Check if running as admin/root
    if not is_admin():
        logger.warning("Running without administrator/root privileges. Some functionality may be limited.")
    
    # Initialize the antivirus
    antivirus = SimpleAntivirus()
    
    # Handle version flag
    if args.version:
        print("Simple Antivirus v1.0.0")
        print(f"Python {antivirus.system_info.get('python_version', 'unknown')}")
        print(f"Platform: {antivirus.system_info.get('platform', 'unknown')} {antivirus.system_info.get('platform_release', '')}")
        return 0
    
    # Handle update flag
    if args.update:
        print("Updating virus signatures...")
        result = antivirus.update_signatures()
        if result.get('success'):
            print(f"Successfully updated {result.get('signature_count', 0)} signatures")
        else:
            print(f"Error: {result.get('error', 'Unknown error')}")
        return 0
    
    # Handle quarantine flag
    if args.quarantine:
        print(f"Quarantining file: {args.quarantine}")
        result = antivirus.quarantine_file(args.quarantine)
        if result.get('success'):
            print(f"Successfully quarantined to: {result.get('quarantine_path')}")
        else:
            print(f"Error: {result.get('error', 'Unknown error')}")
        return 0
    
    # Handle scan
    if args.path:
        print(f"Scanning: {args.path}")
        results = antivirus.scan_path(args.path)
        
        if 'error' in results:
            print(f"Error: {results['error']}")
            return 1
        
        # Print summary
        print("\n=== Scan Complete ===")
        print(f"Path: {results['path']}")
        print(f"Files scanned: {results['files_scanned']}")
        print(f"Threats found: {results['threats_found']}")
        print(f"Scan time: {results['scan_time']:.2f} seconds")
        
        # Print signature matches if any
        if 'signature_matches' in results and results['signature_matches']:
            print("\n=== Signature Matches ===")
            for match in results['signature_matches']:
                print(f"- {match.get('name')}: {match.get('description', 'No description')}")
        
        return 0
    
    # No arguments provided, show help
    print("Simple Antivirus - No action specified. Use --help for usage information.")
    return 0

if __name__ == "__main__":
    sys.exit(main())