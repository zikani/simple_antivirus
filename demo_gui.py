#!/usr/bin/env python3
"""
Demo script for the Simple Antivirus GUI.
"""

import os
import sys
import logging
from PyQt5.QtWidgets import QApplication

# Add the project root to the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join('logs', 'antivirus_gui.log')),
        logging.StreamHandler()
    ]
)

def main():
    """Launch the Simple Antivirus GUI application."""
    from app.gui.main_window import MainWindow
    
    app = QApplication(sys.argv)
    
    # Set application style
    app.setStyle('Fusion')
    
    # Create and show the main window
    window = MainWindow()
    window.show()
    
    # Create some test files in a temporary directory
    create_test_files()
    
    sys.exit(app.exec_())

def create_test_files():
    """Create some test files for demonstration purposes."""
    test_dir = os.path.join(os.path.dirname(__file__), 'test_files')
    os.makedirs(test_dir, exist_ok=True)
    
    test_files = [
        {
            'name': 'clean.txt',
            'content': 'This is a clean text file.\n',
        },
        {
            'name': 'suspicious.py',
            'content': 'import os\nos.system("echo Hello, World!")\n',
        },
        {
            'name': 'eval_test.py',
            'content': 'code = "print(\'Hello, World!\')"\neval(code)\n',
        },
        {
            'name': 'obfuscated.py',
            'content': """# This looks like obfuscated code
import base64
exec(base64.b64decode('cHJpbnQoJ0hlbGxvLCBXb3JsZCEnKQ=='))
""",
        },
        {
            'name': 'suspicious.bat',
            'content': '@echo off\necho This is a suspicious batch file\n',
        },
    ]
    
    for test_file in test_files:
        file_path = os.path.join(test_dir, test_file['name'])
        if not os.path.exists(file_path):
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(test_file['content'])
    
    return test_dir

if __name__ == "__main__":
    main()
