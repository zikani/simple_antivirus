#!/usr/bin/env python3
"""
Launcher for the Simple Antivirus GUI application.
"""

import sys
import os

# Add the project root to the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Ensure logs directory exists
os.makedirs('logs', exist_ok=True)

# Initialize logging before importing other modules
import logging

# Set up the root logger
logging.basicConfig(
    level=logging.DEBUG,  # Set to DEBUG to capture all messages
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join('logs', 'antivirus_gui.log'), mode='w'),  # Overwrite log file
        logging.StreamHandler()
    ]
)

# Set log levels for specific modules
logging.getLogger('PyQt5').setLevel(logging.WARNING)  # Reduce PyQt5 logging
logging.getLogger('urllib3').setLevel(logging.WARNING)  # Reduce urllib3 logging

# Enable debug logging for our application modules
app_logger = logging.getLogger('app')
app_logger.setLevel(logging.DEBUG)

# Log the start of the application
logging.info("=" * 80)
logging.info("Starting SecureShield Antivirus GUI")
logging.info("=" * 80)

# Now import the GUI module
from app.gui.main_window import main

if __name__ == "__main__":
    main()
