"""
Test script to demonstrate virus detection functionality.
"""

import os
import sys
import tempfile
from pathlib import Path

# Add the parent directory to the path so we can import the app
sys.path.insert(0, str(Path(__file__).parent))

from app.core.virus_database import VirusDatabase, create_sample_database

def create_test_files(test_dir):
    """Create test files for virus scanning."""
    # 1. Create a clean file
    clean_file = test_dir / "clean.txt"
    with open(clean_file, 'w', encoding='utf-8') as f:
        f.write("This is a clean file with no threats.")
    
    # 2. Create a file with EICAR test string (known test pattern)
    eicar_file = test_dir / "eicar_test.txt"
    with open(eicar_file, 'w', encoding='utf-8') as f:
        # EICAR test string - this is a standard test pattern that should be detected
        f.write("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    
    # 3. Create a file with a suspicious double extension
    suspicious_file = test_dir / "document.pdf.exe"
    with open(suspicious_file, 'w', encoding='utf-8') as f:
        f.write("This appears to be a PDF but is actually an executable!")
    
    # 4. Create a file with a known MD5 hash
    known_md5_file = test_dir / "known_md5.txt"
    with open(known_md5_file, 'w', encoding='utf-8') as f:
        f.write("")
    
    return [clean_file, eicar_file, suspicious_file, known_md5_file]

def test_virus_detection():
    # Create a temporary directory for test files
    with tempfile.TemporaryDirectory() as temp_dir:
        test_dir = Path(temp_dir) / "test_scan"
        test_dir.mkdir()
        
        # Create a sample database
        print("Creating sample virus database...")
        db = create_sample_database()
        
        # Add a known MD5 signature for an empty file
        db.add_signature(
            name="Test.EmptyFile",
            signature="d41d8cd98f00b204e9800998ecf8427e",  # MD5 of empty string
            signature_type="md5",
            threat_level="high",
            description="Test signature for empty files"
        )
        
        # Create test files
        test_files = create_test_files(test_dir)
        
        # Scan each file and show results
        print("\n=== Starting Virus Scan ===\n")
        
        for test_file in test_files:
            print(f"Scanning: {test_file.name}")
            try:
                is_infected, detections = db.scan_file(str(test_file))
                
                if is_infected:
                    print(f"  [INFECTED] Found {len(detections)} detection(s):")
                    for i, detection in enumerate(detections, 1):
                        print(f"  {i}. {detection['name']} ({detection['threat_level'].upper()})")
                        print(f"     Type: {detection['type']}")
                        if detection.get('description'):
                            print(f"     Description: {detection['description']}")
                else:
                    print("  [CLEAN] No threats detected.")
            except Exception as e:
                print(f"  [ERROR] Failed to scan {test_file.name}: {str(e)}")
            
            print("-" * 50)
    
    print("\n=== Scan Complete ===")

if __name__ == "__main__":
    test_virus_detection()
