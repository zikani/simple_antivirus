"""
Tests for the virus database module.
"""

import os
import tempfile
import unittest
from datetime import datetime, timedelta

from app.core.virus_database import VirusDatabase, create_sample_database


class TestVirusDatabase(unittest.TestCase):
    """Test cases for the VirusDatabase class."""
    
    def setUp(self):
        """Set up test environment."""
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, 'test_virus_db.json')
        self.db = VirusDatabase(self.db_path)
    
    def tearDown(self):
        """Clean up test environment."""
        if os.path.exists(self.db_path):
            os.remove(self.db_path)
        
        # Remove all files in temp directory
        if os.path.exists(self.temp_dir):
            for filename in os.listdir(self.temp_dir):
                file_path = os.path.join(self.temp_dir, filename)
                try:
                    if os.path.isfile(file_path):
                        os.unlink(file_path)
                except Exception as e:
                    print(f'Failed to delete {file_path}. Reason: {e}')
            
            # Remove the directory
            try:
                os.rmdir(self.temp_dir)
            except OSError as e:
                print(f'Failed to remove directory {self.temp_dir}. Reason: {e}')
    
    def test_initialization(self):
        """Test database initialization."""
        self.assertTrue(os.path.exists(self.db_path))
        self.assertIsNotNone(self.db.definitions)
        self.assertIn('version', self.db.definitions)
        self.assertIn('signatures', self.db.definitions)
        self.assertIn('checksums', self.db.definitions)
        self.assertIn('heuristics', self.db.definitions)
    
    def test_add_signature(self):
        """Test adding a signature to the database."""
        # Test adding a valid signature
        result = self.db.add_signature(
            name='Test.Malware',
            signature='test123',
            signature_type='md5',
            threat_level='high',
            description='Test malware signature'
        )
        self.assertTrue(result)
        
        # Verify the signature was added
        self.assertEqual(len(self.db.definitions['signatures']), 1)
        sig_id = next(iter(self.db.definitions['signatures']))
        self.assertEqual(self.db.definitions['signatures'][sig_id]['name'], 'Test.Malware')
        
        # Test adding with invalid signature type
        result = self.db.add_signature(
            name='Test.Invalid',
            signature='test456',
            signature_type='invalid_type',
            threat_level='high'
        )
        self.assertFalse(result)
    
    def test_scan_file(self):
        """Test scanning a file for malware."""
        # Create a temporary test file
        test_file = os.path.join(self.temp_dir, 'test.txt')
        with open(test_file, 'w') as f:
            f.write('This is a test file')
        
        # Add a signature that won't match
        self.db.add_signature(
            name='Test.Malware',
            signature='non_matching_hash',
            signature_type='md5',
            threat_level='high',
            description='This should not match'
        )
        
        # Scan the file - should be clean
        is_infected, detections = self.db.scan_file(test_file)
        self.assertFalse(is_infected)
        self.assertEqual(len(detections), 0)
        
        # Close the file to ensure it can be deleted on Windows
        del f
        
        # Create a new file with different content
        test_file2 = os.path.join(self.temp_dir, 'test2.txt')
        with open(test_file2, 'w') as f:
            f.write('This is a test file with a pattern')
        
        # Add a pattern that will match
        self.db.add_signature(
            name='Test.Pattern',
            signature='test file',
            signature_type='pattern',
            threat_level='medium',
            description='Test pattern match'
        )
        
        # Scan again - should detect the pattern
        is_infected, detections = self.db.scan_file(test_file2)
        self.assertTrue(is_infected)
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]['name'], 'Test.Pattern')
    
    def test_heuristic_detection(self):
        """Test heuristic detection rules."""
        # Create a test file with a suspicious name
        test_file = os.path.join(self.temp_dir, 'document.pdf.exe')
        with open(test_file, 'w') as f:
            f.write('This is a test file')
        
        # Add a heuristic rule for double extensions
        self.db.add_heuristic_rule(
            name='Suspicious.DoubleExtension',
            rule={
                'description': 'Detects files with double extensions',
                'conditions': [
                    {
                        'field': 'filename',
                        'operator': 'regex',
                        'value': r'\\.[^\\.]+\\.[^\\.]+$'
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
        
        # Scan the file - should trigger the heuristic
        is_infected, detections = self.db.scan_file(test_file)
        self.assertTrue(is_infected)
        self.assertGreater(len(detections), 0)
        self.assertEqual(detections[0]['type'], 'heuristic')
    
    def test_database_updates(self):
        """Test updating the database with new definitions."""
        # Create an update with new signatures
        update_data = {
            'version': '1.1.0',
            'signatures': {
                'sig1': {
                    'name': 'Update.Malware.1',
                    'signature': 'update123',
                    'type': 'md5',
                    'threat_level': 'high',
                    'description': 'Updated malware signature',
                    'added': datetime.utcnow().isoformat()
                }
            },
            'heuristics': {
                'heur1': {
                    'name': 'Update.Heuristic.1',
                    'rule': {'test': 'rule'},
                    'description': 'Updated heuristic rule',
                    'added': datetime.utcnow().isoformat()
                }
            }
        }
        
        # Apply the update
        result = self.db.update_database(update_data)
        self.assertTrue(result)
        
        # Verify the update was applied
        self.assertEqual(self.db.definitions['version'], '1.1.0')
        self.assertEqual(len(self.db.definitions['signatures']), 1)
        self.assertEqual(len(self.db.definitions['heuristics']), 1)
    
    def test_sample_database_creation(self):
        """Test creating a sample database."""
        sample_db = create_sample_database()
        db_info = sample_db.get_database_info()
        
        self.assertGreater(db_info['signature_count'], 0)
        self.assertGreater(db_info['heuristic_rule_count'], 0)
        self.assertGreater(db_info['checksum_count'], 0)


if __name__ == '__main__':
    unittest.main()
