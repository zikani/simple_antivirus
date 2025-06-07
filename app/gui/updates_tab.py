from datetime import datetime
from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QLabel, QPushButton, QProgressBar,
                            QGroupBox, QHBoxLayout, QMessageBox)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal
import logging

logger = logging.getLogger(__name__)

class UpdatesTab(QWidget):
    """
    Tab for managing antivirus updates.
    """
    
    update_progress = pyqtSignal(int, str)  # progress_percent, status_message
    update_finished = pyqtSignal(bool, str)  # success, message
    
    def __init__(self, parent=None):
        """Initialize the updates tab."""
        super().__init__(parent)
        from app.core.virus_database import VirusDatabase
        self.virus_db = VirusDatabase()
        self.update_thread = None
        self.current_progress = 0
        self.setup_ui()
        
        # Connect signals
        self.update_finished.connect(self.on_update_complete)
        
        # Initialize with current database info
        self.update_database_info()

    def setup_ui(self):
        """Set up the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(20)
        
        # Title
        title = QLabel("Updates")
        title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
        """)
        
        # Update status group
        status_group = QGroupBox("Update Status")
        status_layout = QVBoxLayout(status_group)
        
        # Last update info
        self.last_update_label = QLabel("Last update check: Never")
        self.update_status_label = QLabel("Virus definitions are up to date")
        self.signature_count_label = QLabel("Signatures: 0")
        
        # Add to layout
        status_layout.addWidget(self.last_update_label)
        status_layout.addWidget(self.update_status_label)
        status_layout.addWidget(self.signature_count_label)
        self.update_status_label.setStyleSheet("color: #4caf50;")
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setVisible(False)
        
        # Status message
        self.status_message = QLabel()
        self.status_message.setVisible(False)
        
        status_layout.addWidget(self.last_update_label)
        status_layout.addWidget(self.update_status_label)
        status_layout.addWidget(self.progress_bar)
        status_layout.addWidget(self.status_message)
        status_layout.addStretch()
        
        # Update button
        self.update_button = QPushButton("Check for Updates")
        self.update_button.clicked.connect(self.check_for_updates)
        
        # Add widgets to main layout
        layout.addWidget(title)
        layout.addWidget(status_group)
        layout.addStretch()
        
        # Bottom buttons
        button_layout = QHBoxLayout()
        button_layout.addStretch()
        button_layout.addWidget(self.update_button)
        
        layout.addLayout(button_layout)
        
        # Connect signals
        self.update_progress.connect(self.on_update_progress)
    
    def update_database_info(self):
        """Update the database information display."""
        try:
            db_info = self.virus_db.get_database_info()
            last_updated = db_info.get('last_updated', 'Never')
            self.last_update_label.setText(f"Last update: {last_updated}")
            
            # Safely get signature count, default to 0 if not available
            signature_count = db_info.get('signature_count', 0)
            if isinstance(signature_count, dict):
                # If signature_count is a dict, sum all values
                signature_count = sum(signature_count.values())
            self.signature_count_label.setText(f"Signatures: {signature_count:,}")
            
            # Update status based on age of definitions
            if last_updated == 'Never':
                self.update_status_label.setText("Virus definitions are out of date!")
                self.update_status_label.setStyleSheet("color: red;")
            else:
                self.update_status_label.setText("Virus definitions are up to date")
                self.update_status_label.setStyleSheet("color: green;")
                
        except Exception as e:
            logger.error(f"Error updating database info: {e}")
            self.signature_count_label.setText("Signatures: Error")
            self.update_status_label.setText("Error checking update status")
            self.update_status_label.setStyleSheet("color: red;")

    def check_for_updates(self):
        """Check for available updates."""
        self.update_button.setEnabled(False)
        self.update_button.setText("Checking for updates...")
        self.status_message.setText("Checking for updates...")
        self.status_message.setVisible(True)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        
        # Run update check in a thread
        from threading import Thread
        def check_update():
            try:
                result = self.virus_db.update_database_from_source()
                if result['success']:
                    # Update display with new info
                    self.update_database_info()
                self.update_finished.emit(result['success'], result.get('message', ''))
            except Exception as e:
                logger.error(f"Error checking for updates: {e}")  
                self.update_finished.emit(False, str(e))
        
        self.update_thread = Thread(target=check_update, daemon=True)
        self.update_thread.start()

    def on_update_complete(self, success: bool, message: str):
        """Handle completion of update check."""
        if success:
            self.update_status_label.setText("Your antivirus is up to date")
            self.update_status_label.setStyleSheet("color: #4caf50;")
            self.status_message.setText(message)
            self.status_message.setStyleSheet("color: #4caf50;")
        else:
            self.update_status_label.setText("Update check failed")
            self.update_status_label.setStyleSheet("color: #f44336;")
            self.status_message.setText(f"Error: {message}")
            self.status_message.setStyleSheet("color: #f44336;")
        
        self.update_button.setText("Check for Updates")
        self.update_button.setEnabled(True)
        
        # Hide progress bar after delay
        QTimer.singleShot(3000, lambda: self.progress_bar.setVisible(False))

    def download_updates(self):
        """Start downloading available updates."""
        self.update_button.setEnabled(False)
        self.update_button.setText("Downloading...")
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        self.status_message.setText("Downloading updates...")
        self.status_message.setVisible(True)
        self.current_progress = 0
        
        # Start the update simulation
        self.update_timer.start(50)
    
    def simulate_update_progress(self):
        """Simulate update download progress."""
        self.current_progress += 1
        
        if self.current_progress <= 100:
            status = "Downloading updates..."
            if self.current_progress > 90:
                status = "Installing updates..."
            
            self.update_progress.emit(self.current_progress, status)
        else:
            self.update_timer.stop()
            self.on_update_complete()
    
    def on_update_progress(self, progress, status):
        """Update the progress bar and status."""
        self.progress_bar.setValue(progress)
        self.status_message.setText(status)
    
    def on_update_complete(self):
        """Handle update completion."""
        self.update_status_label.setText("Your antivirus is up to date")
        self.update_status_label.setStyleSheet("color: #4caf50;")
        self.status_message.setText("Update completed successfully!")
        self.status_message.setStyleSheet("color: #4caf50;")
        self.update_button.setText("Check for Updates")
        self.update_button.clicked.disconnect()
        self.update_button.clicked.connect(self.check_for_updates)
        self.update_button.setEnabled(True)
        
        # Hide progress bar after a delay
        QTimer.singleShot(3000, lambda: self.progress_bar.setVisible(False))
    
    @staticmethod
    def get_current_time():
        """Get current time in a formatted string."""
        from datetime import datetime
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
