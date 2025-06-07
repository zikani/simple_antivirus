#!/usr/bin/env python3
"""
Test script for the Simple Antivirus scanner.
"""

import os
import sys
import logging
from datetime import datetime

# Add the project root to the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join('..', 'logs', 'test_scanner.log')),
        logging.StreamHandler()
    ]
)

def test_scanner():
    """Test the file scanner with various test cases."""
    from app.core.scanner import FileScanner
    from app.core.signatures import SignatureDatabase
    
    logger = logging.getLogger('test_scanner')
    logger.info("Starting scanner tests...")
    
    # Initialize scanner
    scanner = FileScanner()
    
    # Test directory
    test_dir = os.path.join(os.path.dirname(__file__), 'test_files')
    os.makedirs(test_dir, exist_ok=True)
    
    # Create test files
    test_files = [
        {
            'name': 'clean.txt',
            'content': 'This is a clean text file.\n',
            'expected_threats': 0
        },
        {
            'name': 'suspicious.py',
            'content': 'import os\nos.system("echo Hello, World!")\n',
            'expected_threats': 1
        },
        {
            'name': 'eval_test.py',
            'content': 'code = "print(\'Hello, World!\')"\neval(code)\n',
            'expected_threats': 1
        },
        {
            'name': 'large_file.bin',
            'content': 'A' * (101 * 1024 * 1024),  # 101MB file
            'expected_threats': 1  # Should be skipped due to size
        }
    ]
    
    # Create test files
    for test_file in test_files:
        file_path = os.path.join(test_dir, test_file['name'])
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(test_file['content'])
        logger.info(f"Created test file: {file_path}")
    
    # Test 1: Scan a single clean file
    logger.info("\n--- Test 1: Scan a single clean file ---")
    clean_file = os.path.join(test_dir, 'clean.txt')
    result = scanner.scan_file(clean_file)
    logger.info(f"Scan result for {clean_file}:")
    logger.info(f"  Infected: {result.get('infected', False)}")
    logger.info(f"  Threats: {len(result.get('threats', []))}")
    logger.info(f"  File type: {result.get('file_type')}")
    
    # Test 2: Scan a suspicious file
    logger.info("\n--- Test 2: Scan a suspicious file ---")
    suspicious_file = os.path.join(test_dir, 'suspicious.py')
    result = scanner.scan_file(suspicious_file)
    logger.info(f"Scan result for {suspicious_file}:")
    logger.info(f"  Infected: {result.get('infected', False)}")
    logger.info(f"  Threats: {len(result.get('threats', []))}")
    for i, threat in enumerate(result.get('threats', []), 1):
        logger.info(f"  Threat {i}: {threat.get('name')} - {threat.get('description')}")
    
    # Test 3: Scan a directory
    logger.info("\n--- Test 3: Scan a directory ---")
    results = scanner.scan_directory(test_dir)
    logger.info(f"Scanned {len(results)} files in {test_dir}")
    
    # Print summary
    infected_files = [r for r in results if r.get('infected', False)]
    logger.info(f"\n--- Scan Summary ---")
    logger.info(f"Total files scanned: {len(results)}")
    logger.info(f"Infected files: {len(infected_files)}")
    total_threats = sum(len(r.get('threats', [])) for r in results)
    logger.info(f"Total threats found: {total_threats}")
    
    # Clean up
    import time
    max_attempts = 3
    
    for test_file in test_files:
        file_path = os.path.join(test_dir, test_file['name'])
        if os.path.exists(file_path):
            for attempt in range(max_attempts):
                try:
                    os.remove(file_path)
                    break
                except PermissionError as e:
                    if attempt == max_attempts - 1:
                        logger.warning(f"Failed to delete {file_path}: {e}")
                        break
                    time.sleep(1)  # Wait a second before retrying
    
    # Remove the test directory if it's empty
    try:
        os.rmdir(test_dir)
    except OSError as e:
        logger.warning(f"Failed to remove directory {test_dir}: {e}")
    
    logger.info("Test completed.")

if __name__ == "__main__":
    test_scanner()
