"""
Tests for the quarantine functionality.
"""
import os
import sys
import unittest
import tempfile
import shutil
from pathlib import Path

# Add the parent directory to the path so we can import the app
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.core.quarantine import QuarantineManager


class TestQuarantine(unittest.TestCase):
    """Test cases for the quarantine functionality."""

    def setUp(self):
        """Set up test environment."""
        # Create a temporary directory for testing
        self.test_dir = tempfile.mkdtemp()
        self.quarantine_dir = os.path.join(self.test_dir, 'quarantine')
        self.quarantine = QuarantineManager(quarantine_dir=self.quarantine_dir)
        
        # Create a test file
        self.test_file = os.path.join(self.test_dir, 'test_file.txt')
        with open(self.test_file, 'w', encoding='utf-8') as f:
            f.write('This is a test file.')
    
    def tearDown(self):
        """Clean up after tests."""
        # Remove the test directory and all its contents
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_quarantine_file(self):
        """Test quarantining a file."""
        # Quarantine the test file
        success, message = self.quarantine.quarantine_file(
            self.test_file,
            threat_name='Test.Threat'
        )
        
        # Check if quarantine was successful
        self.assertTrue(success)
        self.assertIn('Successfully quarantined', message)
        
        # Check if the original file is gone
        self.assertFalse(os.path.exists(self.test_file))
        
        # Check if the file exists in quarantine
        items = self.quarantine.get_quarantined_items()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['file_name'], 'test_file.txt')
        self.assertEqual(items[0]['threat_name'], 'Test.Threat')
    
    def test_restore_file(self):
        """Test restoring a quarantined file."""
        # First quarantine the file
        success, _ = self.quarantine.quarantine_file(
            self.test_file,
            threat_name='Test.Threat'
        )
        self.assertTrue(success)
        
        # Get the quarantine ID
        items = self.quarantine.get_quarantined_items()
        self.assertEqual(len(items), 1)
        qid = items[0]['qid']
        
        # Restore the file
        success, message = self.quarantine.restore_file(qid)
        self.assertTrue(success)
        self.assertIn('Successfully restored', message)
        
        # Check if the file was restored
        self.assertTrue(os.path.exists(self.test_file))
        with open(self.test_file, 'r', encoding='utf-8') as f:
            content = f.read()
        self.assertEqual(content, 'This is a test file.')
        
        # Check that it's no longer in quarantine
        items = self.quarantine.get_quarantined_items()
        self.assertEqual(len(items), 0)
    
    def test_delete_file(self):
        """Test deleting a quarantined file."""
        # First quarantine the file
        success, _ = self.quarantine.quarantine_file(
            self.test_file,
            threat_name='Test.Threat'
        )
        self.assertTrue(success)
        
        # Get the quarantine ID
        items = self.quarantine.get_quarantined_items()
        self.assertEqual(len(items), 1)
        qid = items[0]['qid']
        
        # Get the quarantine path
        q_path = items[0]['quarantined_path']
        
        # Delete the file
        success, message = self.quarantine.delete_file(qid)
        self.assertTrue(success)
        self.assertIn('permanently deleted', message)
        
        # Check that the file is gone
        self.assertFalse(os.path.exists(q_path))
        
        # Check that it's no longer in quarantine
        items = self.quarantine.get_quarantined_items()
        self.assertEqual(len(items), 0)


if __name__ == '__main__':
    unittest.main()
