"""
Scan tab for the SecureShield Antivirus application.
"""

import os
import logging
from datetime import datetime
from typing import Dict, List
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QProgressBar, QTextEdit, QCheckBox,
    QMessageBox, QMenu, QAction, QFileDialog
)
from PyQt5.QtCore import Qt, pyqtSignal, QTimer, QDateTime

from app.core.scanner import Scanner
from app.core.threads import ScanThread
from app.core.utils import format_size
from PyQt5.QtCore import QObject, pyqtSlot

logger = logging.getLogger(__name__)

class ScanTab(QWidget):
    """Tab widget for displaying scan controls and results."""
    
    scan_started = pyqtSignal()
    scan_stopped = pyqtSignal()
    scan_finished = pyqtSignal()
    
    def __init__(self, scan_type="Full Scan", parent=None):
        super().__init__(parent)
        self.scan_type = scan_type
        self.scanner = Scanner()  # Single source of truth for scanning
        self.scan_thread = None  # Initialize scan thread
        self.current_threats = []  # Store threats found in current scan
        self._scan_in_progress = False
        self.setup_ui()
        
        # Initialize logs
        self.log_entries = []
        self.max_log_entries = 1000  # Keep last 1000 entries
        
        # Connect scanner signals
        self._connect_scanner_signals()

    def _connect_scanner_signals(self):
        """Connect scanner signals to slots."""
        try:
            # Connect scanner signals to update the UI
            self.scanner.scan_progress.connect(self.update_progress)
            self.scanner.scan_finished.connect(self.on_scan_finished)
            self.scanner.threat_found.connect(self.on_threat_found)
            
            # Connect auto-quarantine setting
            if hasattr(self, 'auto_quarantine_cb'):
                self.auto_quarantine_cb.stateChanged.connect(self.on_auto_quarantine_changed)
                
        except Exception as e:
            logger.error(f"Error connecting scanner signals: {str(e)}")
            self.log_message(f"Error initializing scanner: {str(e)}", "error")
    
    def setup_ui(self):
        """Set up the user interface for the scan tab."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)
        
        # Add a label indicating the scan type
        self.label = QLabel(f"{self.scan_type} content will be displayed here")
        self.label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.label)
        
        # Add scan controls
        controls = QHBoxLayout()
        
        # Left side: Scan options
        options_layout = QHBoxLayout()
        
        # Auto-quarantine option
        self.auto_quarantine_cb = QCheckBox("Auto-quarantine threats")
        self.auto_quarantine_cb.setToolTip("Automatically quarantine detected threats")
        options_layout.addWidget(self.auto_quarantine_cb)
        
        # Add stretch to push options to the left
        options_layout.addStretch()
        
        # Right side: Action buttons
        btn_layout = QHBoxLayout()
        
        self.start_btn = QPushButton(f"Start {self.scan_type}")
        self.start_btn.clicked.connect(self.on_start_clicked)
        
        self.stop_btn = QPushButton("Stop Scan")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.on_stop_clicked)
        
        btn_layout.addWidget(self.start_btn)
        btn_layout.addWidget(self.stop_btn)
        
        # Add layouts to main controls
        controls.addLayout(options_layout, 1)
        controls.addLayout(btn_layout)
        layout.addLayout(controls)
        
        # Add a progress bar
        self.progress = QProgressBar()
        self.progress.setTextVisible(True)
        self.progress.setFormat("Ready")
        layout.addWidget(self.progress)
        
        # Add a log area with context menu
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setPlaceholderText("Scan log will appear here...")
        self.log.setContextMenuPolicy(Qt.CustomContextMenu)
        self.log.customContextMenuRequested.connect(self.show_log_context_menu)
        layout.addWidget(self.log)
        
        # Set up context menu actions
        self.setup_context_menu()
        
        # Set up auto-clear timer
        self.log_clear_timer = QTimer(self)
        self.log_clear_timer.timeout.connect(self.clear_old_logs)
        self.log_clear_timer.start(3600000)  # Check every hour
    
    def on_start_clicked(self):
        """Handle start scan button click."""
        if self.scan_thread and self.scan_thread.isRunning():
            return
            
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.auto_quarantine_cb.setEnabled(False)
        self.progress.setValue(0)
        self.progress.setFormat("Scanning... %p%")
        
        # Clear previous scan results
        self.current_threats = []
        self.log.clear()
        
        # Configure and start scan thread
        self.scan_thread = ScanThread(scan_type=self.scan_type.lower().replace(" ", "_"))
        self.scan_thread.progress_updated.connect(self.update_progress)
        self.scan_thread.scan_finished.connect(self.on_scan_finished)
        self.scan_thread.start()
        
        self.scan_started.emit()
        
    def on_stop_clicked(self):
        """Handle scan stop button click."""
        if self.scan_thread and self.scan_thread.isRunning():
            self.scan_thread.stop()
            self.scan_thread.wait()
            
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.auto_quarantine_cb.setEnabled(True)
        self.progress.setFormat("Scan stopped")
        
        self.scan_stopped.emit()

    def on_scan_finished(self, results: dict):
        """Handle scan completion."""
        self.scan_finished.emit()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.auto_quarantine_cb.setEnabled(True)
        
        # Update progress bar
        self.progress.setValue(100)
        self.progress.setFormat("Scan completed")
        
        # Log completion
        if results.get('infected', False):
            self.add_log_entry("\n[!] Scan completed with threats found!", is_error=True)
            self.add_log_entry(f"Found {len(self.current_threats)} potential threats.")
        else:
            self.add_log_entry("\n[✓] Scan completed. No threats found.")
    
    def log_message(self, message: str, level: str = "info"):
        """Log a message with the specified level."""
        if level.lower() == "error":
            self.add_log_entry(f"[ERROR] {message}", is_error=True)
        else:
            self.add_log_entry(message)
            
    def on_auto_quarantine_changed(self, state):
        """Handle auto-quarantine checkbox state change."""
        if hasattr(self, 'scanner') and self.scanner:
            self.scanner.auto_clean = (state == Qt.Checked)
            
    def on_threat_found(self, threat: Dict):
        """Handle when a threat is found during scanning."""
        # Add threat to current threats list
        self.current_threats.append(threat)
        
        # Format the threat message
        threat_msg = [
            f"\n[!] Threat detected: {threat.get('name', 'Unknown')}",
            f"    Path: {threat.get('file', 'Unknown')}",
            f"    Type: {threat.get('type', 'Unknown')}",
            f"    Threat Level: {threat.get('threat_level', 'Medium')}"
        ]
        
        # Add file size if available
        if 'file' in threat and os.path.exists(threat['file']):
            try:
                file_size = os.path.getsize(threat['file'])
                threat_msg.append(f"    Size: {format_size(file_size)}")
            except OSError:
                pass
        
        # Add quarantine status if available
        if 'quarantined' in threat:
            status = "✅ Quarantined successfully" if threat['quarantined'] else "❌ Quarantine failed"
            threat_msg.append(f"    Status: {status}")
            if 'quarantine_message' in threat:
                threat_msg.append(f"    {threat['quarantine_message']}")
        
        # Add description if available
        if 'description' in threat:
            threat_msg.append(f"    Description: {threat['description']}")
        
        # Log the threat
        self.add_log_entry("\n".join(threat_msg), is_error=True)

    def update_progress(self, value: int, status: str, current_file: str):
        """Update scan progress information."""
        self.progress.setValue(value)
        self.progress.setFormat(f"{status} - {value}%")
        
        # Only update the log with current file occasionally to avoid UI slowdown
        if not hasattr(self, '_last_log_progress') or value - self._last_log_progress >= 5:
            self._last_log_progress = value
            self.add_log_entry(f"{status} - {value}%")
            if current_file:
                self.add_log_entry(f"Scanning: {current_file}")
    
    def add_log_entry(self, message: str, is_error: bool = False):
        """Add a timestamped entry to the scan log."""
        timestamp = QDateTime.currentDateTime().toString("[yyyy-MM-dd hh:mm:ss] ")
        log_entry = f"{timestamp}{message}"
        
        # Add to log entries list
        self.log_entries.append((timestamp, message, is_error))
        
        # Keep only the most recent entries
        if len(self.log_entries) > self.max_log_entries:
            self.log_entries.pop(0)
        
        # Update the log display
        if is_error:
            self.log.append(f'<span style="color: #f44336;">{log_entry}</span>')
        else:
            self.log.append(log_entry)
        
        # Scroll to bottom
        self.log.verticalScrollBar().setValue(
            self.log.verticalScrollBar().maximum()
        )
        
        # Log errors
        if is_error:
            logger.error(message)

    def setup_context_menu(self):
        """Set up context menu for log area."""
        self.log_menu = QMenu(self)
        
        # Add actions
        self.copy_action = QAction("Copy", self)
        self.copy_action.triggered.connect(self.copy_log)
        self.log_menu.addAction(self.copy_action)
        
        self.clear_action = QAction("Clear", self)
        self.clear_action.triggered.connect(self.clear_log)
        self.log_menu.addAction(self.clear_action)
        
        self.save_action = QAction("Save Log...", self)
        self.save_action.triggered.connect(self.save_log)
        self.log_menu.addAction(self.save_action)

    def show_log_context_menu(self, point):
        """Show the context menu for the log area."""
        self.log_menu.exec_(self.log.mapToGlobal(point))
        
    def copy_log(self):
        """Copy selected text to clipboard."""
        self.log.copy()
        
    def clear_old_logs(self):
        """Clear log entries that exceed max_log_entries."""
        if len(self.log_entries) > self.max_log_entries:
            # Keep only the most recent entries
            self.log_entries = self.log_entries[-self.max_log_entries:]
            self.log.setPlainText("\n".join(entry['text'] for entry in self.log_entries))
    
    def clear_log(self):
        """Clear the log area."""
        self.log.clear()
        self.log_entries = []
        
    def save_log(self):
        """Save the log content to a file."""
        file_name, _ = QFileDialog.getSaveFileName(
            self, "Save Log", "", "Log Files (*.log);;All Files (*)")
        if file_name:
            try:
                with open(file_name, 'w', encoding='utf-8') as f:
                    f.write(self.log.toPlainText())
                self.add_log_entry(f"Log saved to {file_name}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save log: {str(e)}")

