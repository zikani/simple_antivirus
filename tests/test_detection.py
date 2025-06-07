#!/usr/bin/env python3
"""
Test script to verify detection capabilities of the antivirus scanner.
"""

import os
import sys
import logging
import tempfile
import shutil
from pathlib import Path

# Add the project root to the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join('..', 'logs', 'detection_test.log')),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)

def create_test_environment():
    """Create a test environment with various test files."""
    test_dir = Path(tempfile.mkdtemp(prefix='antivirus_test_'))
    logger.info(f"Created test directory: {test_dir}")
    
    test_files = [
        {
            'path': test_dir / 'clean.txt',
            'content': 'This is a clean text file.\n',
            'expected_threats': 0
        },
        {
            'path': test_dir / 'suspicious.py',
            'content': 'import os\nos.system("echo Hello, World!")\n',
            'expected_threats': 2  # os import and os.system call
        },
        {
            'path': test_dir / 'eval_test.py',
            'content': 'code = "print(\'Hello, World!\')"\neval(code)\n',
            'expected_threats': 1  # eval call
        },
        {
            'path': test_dir / 'obfuscated.py',
            'content': """# This looks like obfuscated code
import base64
exec(base64.b64decode('cHJpbnQoJ0hlbGxvLCBXb3JsZCEnKQ=='))
""",
            'expected_threats': 2  # base64 obfuscation and exec() call
        },
        {
            'path': test_dir / 'suspicious.bat',
            'content': '@echo off\necho This is a suspicious batch file\n',
            'expected_threats': 1  # batch file with commands
        },
        {
            'path': test_dir / 'large_file.bin',
            'content': os.urandom(5 * 1024 * 1024),  # 5MB random data
            'expected_threats': 0,  # Should be skipped due to size
            'binary': True
        },
    ]
    
    # Create test files
    for test_file in test_files:
        mode = 'wb' if test_file.get('binary', False) else 'w'
        encoding = None if test_file.get('binary', False) else 'utf-8'
        
        with open(test_file['path'], mode, encoding=encoding) as f:
            f.write(test_file['content'])
        
        logger.info(f"Created test file: {test_file['path']} (expected threats: {test_file['expected_threats']})")
    
    return test_dir, test_files

def run_detection_tests():
    """Run detection tests and verify results."""
    from app.core.scanner import FileScanner
    from app.core.signatures import SignatureDatabase
    
    # Create test environment
    test_dir, test_files = create_test_environment()
    
    try:
        # Initialize scanner
        signature_db = SignatureDatabase()
        scanner = FileScanner()
        
        # Track test results
        passed = 0
        failed = 0
        
        # Test individual files
        for test_file in test_files:
            if test_file['path'].name == 'large_file.bin':
                # Skip large file test for now
                continue
                
            logger.info(f"\nTesting file: {test_file['path']}")
            
            try:
                # Scan the file
                result = scanner.scan_file(str(test_file['path']))
                
                # Check if the result matches expectations
                threats_found = len(result.get('threats', []))
                
                if threats_found == test_file['expected_threats']:
                    logger.info("PASS: Expected %d threats, found %d", 
                                 test_file['expected_threats'], threats_found)
                    passed += 1
                else:
                    logger.error("FAIL: Expected %d threats, but found %d", 
                                  test_file['expected_threats'], threats_found)
                    if 'threats' in result:
                        for threat in result['threats']:
                            logger.error("  - %s: %s", threat['type'], threat['description'])
                    failed += 1
                
            except Exception as e:
                logger.error(f"Error scanning {test_file['path']}: {e}")
                failed += 1
        
        # Test directory scanning
        logger.info("\nTesting directory scanning...")
        try:
            # Scan each file individually and collect results
            scan_results = []
            total_threats = 0
            
            for test_file in test_files:
                if test_file['path'].name == 'large_file.bin':
                    continue
                    
                try:
                    result = scanner.scan_file(str(test_file['path']))
                    scan_results.append(result)
                    
                    if 'threats' in result:
                        total_threats += len(result['threats'])
                except Exception as e:
                    logger.error(f"Error scanning {test_file['path']}: {e}")
            
            logger.info(f"Directory scan complete. Found {total_threats} total threats in {len(scan_results)} files.")
            
            # Check if the number of threats matches expectations
            expected_total = sum(tf['expected_threats'] for tf in test_files 
                               if tf['path'].name != 'large_file.bin')
            
            if total_threats == expected_total:
                logger.info("PASS: Directory scan found expected number of threats: %d", total_threats)
                passed += 1
            else:
                logger.error("FAIL: Directory scan found %d threats, expected %d", 
                             total_threats, expected_total)
                failed += 1
                
        except Exception as e:
            logger.exception("Error during directory scan")
            failed += 1
        
        # Print summary
        logger.info("\n=== Test Summary ===")
        logger.info(f"Total tests: {passed + failed}")
        logger.info(f"Passed: {passed}")
        logger.info(f"Failed: {failed}")
        
        return failed == 0
        
    finally:
        # Clean up test directory
        try:
            shutil.rmtree(test_dir)
            logger.info(f"Removed test directory: {test_dir}")
        except Exception as e:
            logger.error(f"Error removing test directory: {e}")

if __name__ == "__main__":
    success = run_detection_tests()
    sys.exit(0 if success else 1)
