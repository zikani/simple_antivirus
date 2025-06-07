from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QGroupBox, QFormLayout,
                            QCheckBox, QComboBox, QLabel, QPushButton, QMessageBox)
from PyQt5.QtCore import Qt, pyqtSignal
import logging
from app.core.config import Config

logger = logging.getLogger(__name__)


class SettingsTab(QWidget):
    """Settings tab for SecureShield Antivirus."""
    
    settings_saved = pyqtSignal(dict)  # Signal emitted when settings are saved
    
    def __init__(self, parent=None):
        """Initialize the settings tab."""
        super().__init__(parent)
        self.config = Config()
        self.setup_ui()
        self.load_settings_from_config()
    
    def setup_ui(self):
        """Set up the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(20)
        
        # Settings group
        settings_group = QGroupBox("General Settings")
        settings_layout = QFormLayout(settings_group)
        
        # Auto-start with system
        self.auto_start = QCheckBox("Start with system")
        self.auto_start.setChecked(True)
        
        # Auto-update
        self.auto_update = QCheckBox("Check for updates automatically")
        self.auto_update.setChecked(True)
        
        # Scan sensitivity
        sensitivity_label = QLabel("Scan Sensitivity:")
        self.sensitivity = QComboBox()
        self.sensitivity.addItems(["Low", "Medium", "High"])
        self.sensitivity.setCurrentIndex(1)  # Default to Medium
        
        # Add settings to layout
        settings_layout.addRow(self.auto_start)
        settings_layout.addRow(self.auto_update)
        settings_layout.addRow(sensitivity_label, self.sensitivity)
        
        # Protection settings group
        protection_group = QGroupBox("Real-time Protection")
        protection_layout = QFormLayout(protection_group)
        
        # Real-time protection toggle
        self.real_time_protection = QCheckBox("Enable real-time protection")
        self.real_time_protection.setChecked(True)
        
        # File system protection
        self.fs_protection = QCheckBox("File system protection")
        self.fs_protection.setChecked(True)
        
        # Network protection
        self.network_protection = QCheckBox("Network protection")
        self.network_protection.setChecked(True)
        
        # Add protection settings to layout
        protection_layout.addRow(self.real_time_protection)
        protection_layout.addRow(self.fs_protection)
        protection_layout.addRow(self.network_protection)
        
        # Save button
        save_btn = QPushButton("Save Settings")
        save_btn.setFixedWidth(150)
        save_btn.clicked.connect(self.save_settings)
        
        # Add widgets to main layout
        layout.addWidget(settings_group)
        layout.addWidget(protection_group)
        layout.addStretch()
        layout.addWidget(save_btn, alignment=Qt.AlignRight)
    
    def get_settings(self):
        """Get the current settings."""
        return {
            'auto_start': self.auto_start.isChecked(),
            'auto_update': self.auto_update.isChecked(),
            'scan_sensitivity': self.sensitivity.currentText(),
            'realtime_protection': self.real_time_protection.isChecked(),
            'fs_protection': self.fs_protection.isChecked(),
            'network_protection': self.network_protection.isChecked()
        }
    
    def save_settings(self):
        """Save the current settings."""
        try:
            settings = self.get_settings()
            
            # Update core configuration
            for key, value in settings.items():
                self.config.set(key, value)
            
            # Emit signal for GUI components
            self.settings_saved.emit(settings)
            
            QMessageBox.information(
                self,
                'Settings Saved',
                'Your settings have been saved successfully.'
            )
            logger.info("Settings saved successfully")
            
        except Exception as e:
            QMessageBox.critical(
                self,
                'Error',
                f'Failed to save settings: {str(e)}'
            )
            logger.error(f"Error saving settings: {e}")
            
    def load_settings_from_config(self):
        """Load settings from core configuration."""
        try:
            settings = {
                'auto_start': self.config.get('auto_start', True),
                'auto_update': self.config.get('auto_update', True),
                'scan_sensitivity': self.config.get('scan_sensitivity', 'Medium'),
                'realtime_protection': self.config.get('realtime_protection', True),
                'fs_protection': self.config.get('fs_protection', True),
                'network_protection': self.config.get('network_protection', True)
            }
            self.load_settings(settings)
            logger.info("Settings loaded from configuration")
        except Exception as e:
            logger.error(f"Error loading settings from config: {e}")
    
    def load_settings(self, settings):
        """Load settings into the UI."""
        self.auto_start.setChecked(settings.get('auto_start', True))
        self.auto_update.setChecked(settings.get('auto_update', True))
        self.sensitivity.setCurrentText(settings.get('sensitivity', 'Medium'))
        self.real_time_protection.setChecked(settings.get('real_time_protection', True))
        self.fs_protection.setChecked(settings.get('fs_protection', True))
        self.network_protection.setChecked(settings.get('network_protection', True))