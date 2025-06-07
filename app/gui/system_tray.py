"""
System tray functionality for SecureShield Antivirus.
"""

import logging
from PyQt5.QtWidgets import QSystemTrayIcon, QMenu, QApplication, QAction
from PyQt5.QtCore import pyqtSignal, QObject

from app.core.config import COLORS
from app.resources import icons

logger = logging.getLogger(__name__)

class SystemTray(QObject):
    """System tray icon and menu for SecureShield Antivirus."""
    
    # Signals
    show_window = pyqtSignal()
    start_quick_scan = pyqtSignal()
    check_updates = pyqtSignal()
    show_quarantine = pyqtSignal()
    toggle_protection = pyqtSignal(bool)
    show_settings = pyqtSignal()
    exit_app = pyqtSignal()
    
    def __init__(self, parent=None):
        super().__init__(parent)
        logger.debug("Initializing SystemTray")
        self.tray_icon = None
        self.tray_menu = None
        self.tray_status_action = None
        self.scan_status_action = None
        self.protection_action = None
        self.protection_enabled = True
        self.scan_in_progress = False
        
        # Create the application instance if it doesn't exist
        self.app = QApplication.instance()
        if self.app is None:
            logger.debug("Creating QApplication instance")
            import sys
            self.app = QApplication(sys.argv)
        
        # Check if system tray is available
        if not QSystemTrayIcon.isSystemTrayAvailable():
            logger.error("No system tray available on this system")
            return
            
        if not QSystemTrayIcon.supportsMessages():
            logger.warning("System tray does not support messages")
        
        # Set application name and organization
        self.app.setApplicationName("SecureShield Antivirus")
        self.app.setOrganizationName("SecureShield")
        
        # Set application to quit when last window is closed
        self.app.setQuitOnLastWindowClosed(False)
        
        self.setup_tray_icon()
    
    def setup_tray_icon(self):
        """Initialize the system tray icon and menu."""
        logger.debug("Setting up tray icon")
        
        try:
            # First try to load the icon from resources
            app_icon = icons.app(16)
            
            # If icon loading fails, try to use a built-in icon
            if app_icon is None or app_icon.isNull():
                logger.warning("Failed to load app icon from resources, trying built-in icon")
                from PyQt5.QtGui import QIcon
                from PyQt5.QtWidgets import QStyle
                app_icon = QIcon(":/icons/app.ico")  # Try to load from resources
                
                # If still no icon, use a system icon as fallback
                if app_icon.isNull() or app_icon.pixmap(16, 16).isNull():
                    logger.warning("Failed to load icon from resources, using system icon")
                    app_icon = self.app.style().standardIcon(QStyle.SP_ComputerIcon)
                    
                    if app_icon.isNull():
                        logger.error("Failed to load any icon")
                        return
            
            # Create system tray icon with parent
            logger.debug("Creating QSystemTrayIcon instance")
            self.tray_icon = QSystemTrayIcon()
            
            if self.tray_icon is None:
                logger.error("Failed to create QSystemTrayIcon")
                return
            
            # Set the icon
            logger.debug("Setting tray icon")
            self.tray_icon.setIcon(app_icon)
            self.tray_icon.setToolTip("SecureShield Antivirus")
            
            # Set the parent after setting the icon
            self.tray_icon.setParent(self.app)
            
            logger.debug("Tray icon created and configured successfully")
            
        except Exception as e:
            logger.error(f"Error setting up tray icon: {str(e)}", exc_info=True)
            return
        
        # Create tray menu
        self.tray_menu = QMenu()
        
        # Status section
        self.tray_status_action = QAction("Protection Active", self.parent())
        self.tray_status_action.setEnabled(False)
        self.tray_status_action.setIcon(icons.status('protected', 16, COLORS['success']))
        
        # Scan status section (initially hidden)
        self.scan_status_action = QAction("No scan in progress", self.parent())
        self.scan_status_action.setEnabled(False)
        self.scan_status_action.setIcon(icons.status('scan', 16))
        self.scan_status_action.setVisible(False)
        
        # Toggle real-time protection with icon
        self.protection_action = QAction("Real-time Protection", self.parent())
        self.protection_action.setIcon(icons.feature('realtime', 16, COLORS['success']))
        self.protection_action.setCheckable(True)
        self.protection_action.setChecked(True)
        self.protection_action.triggered.connect(self.on_protection_toggled)
        
        # Quick actions
        quick_scan_action = QAction("Quick Scan", self.parent())
        quick_scan_action.setIcon(icons.action('start', 16))
        quick_scan_action.triggered.connect(self.start_quick_scan.emit)
        
        update_action = QAction("Check for Updates", self.parent())
        update_action.setIcon(icons.nav('updates', 16))
        update_action.triggered.connect(self.check_updates.emit)
        
        quarantine_action = QAction("View Quarantine", self.parent())
        quarantine_action.setIcon(icons.nav('quarantine', 16))
        quarantine_action.triggered.connect(self.show_quarantine.emit)
        
        settings_action = QAction("Settings", self.parent())
        settings_action.setIcon(icons.nav('settings', 16))
        settings_action.triggered.connect(self.show_settings.emit)
        
        show_action = QAction("Show SecureShield", self.parent())
        show_action.setIcon(icons.app(16))
        show_action.triggered.connect(self.show_window.emit)
        
        exit_action = QAction("Exit", self.parent())
        exit_action.setIcon(icons.action('cancel', 16))
        exit_action.triggered.connect(self.exit_app.emit)
        
        # Build the menu
        self.tray_menu.addAction(self.tray_status_action)
        self.tray_menu.addAction(self.scan_status_action)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(quick_scan_action)
        self.tray_menu.addAction(update_action)
        self.tray_menu.addAction(quarantine_action)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(self.protection_action)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(settings_action)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction(show_action)
        self.tray_menu.addAction(exit_action)
        
        # Set the tray menu
        self.tray_icon.setContextMenu(self.tray_menu)
        
        # Connect double-click to show window
        self.tray_icon.activated.connect(self.on_tray_icon_activated)
        
        # Show the tray icon
        if not hasattr(self, 'tray_icon') or self.tray_icon is None:
            logger.error("Cannot show tray icon: not initialized")
            return
            
        try:
            # Ensure the icon is set before showing
            if self.tray_icon.icon().isNull():
                logger.error("Tray icon has no icon set")
                # Try to set a default icon
                from PyQt5.QtWidgets import QStyle
                default_icon = self.app.style().standardIcon(QStyle.SP_ComputerIcon)
                self.tray_icon.setIcon(default_icon)
                
                if self.tray_icon.icon().isNull():
                    logger.error("Failed to set any icon for the tray")
                    return
            
            # Make sure the menu is set before showing
            if not self.tray_icon.contextMenu() and hasattr(self, 'tray_menu') and self.tray_menu:
                self.tray_icon.setContextMenu(self.tray_menu)
            
            # Show the tray icon
            logger.debug("Showing tray icon")
            self.tray_icon.show()
            
            # Verify it's visible
            if not self.tray_icon.isVisible():
                logger.error("Tray icon is not visible after show()")
                # Try one more time with a small delay
                from PyQt5.QtCore import QTimer
                QTimer.singleShot(1000, self._check_tray_visibility)
            else:
                logger.debug("Tray icon shown successfully")
                
            # Force an update of the system tray area
            self.tray_icon.hide()
            self.tray_icon.show()
                
        except Exception as e:
            logger.error(f"Error showing tray icon: {str(e)}", exc_info=True)
    
    def on_tray_icon_activated(self, reason):
        """Handle tray icon activation (e.g., double-click)."""
        if reason == QSystemTrayIcon.DoubleClick:
            self.show_window.emit()
    
    def on_protection_toggled(self, checked):
        """Handle real-time protection toggle."""
        self.protection_enabled = checked
        self.toggle_protection.emit(checked)
        self.update_protection_status(checked)
    
    def update_protection_status(self, enabled):
        """Update the protection status in the tray icon."""
        status_text = "Protection Active" if enabled else "Protection Disabled"
        icon_name = 'protected' if enabled else 'warning'
        icon_color = COLORS['success'] if enabled else COLORS['warning']
        
        self.tray_status_action.setText(status_text)
        self.tray_status_action.setIcon(icons.status(icon_name, 16, icon_color))
        self.protection_action.setIcon(icons.feature('realtime', 16, icon_color))
        self.protection_action.setChecked(enabled)
        
        # Update tooltip
        self.tray_icon.setToolTip(f"SecureShield Antivirus\n{status_text}")
    
    def update_scan_status(self, in_progress, status_text=None):
        """Update the scan status in the tray icon."""
        self.scan_in_progress = in_progress
        self.scan_status_action.setVisible(in_progress)
        
        if status_text:
            self.scan_status_action.setText(status_text)
        
        # Update tooltip with scan status
        tooltip = "SecureShield Antivirus\n"
        tooltip += f"Protection: {'Active' if self.protection_enabled else 'Disabled'}\n"
        tooltip += f"Scan: {'In Progress' if in_progress else 'Idle'}"
        self.tray_icon.setToolTip(tooltip)
    
    def show_message(self, title, message, icon=QSystemTrayIcon.Information, timeout=3000):
        """Show a system tray notification."""
        self.tray_icon.showMessage(title, message, icon, timeout)
    
    def show(self):
        """Show the system tray icon."""
        self.tray_icon.show()
    
    def hide(self):
        """Hide the system tray icon."""
        self.tray_icon.hide()
    
    def is_visible(self):
        """Check if the system tray icon is visible."""
        if not hasattr(self, 'tray_icon') or self.tray_icon is None:
            return False
        return self.tray_icon.isVisible()
        
    def _check_tray_visibility(self):
        """Check if the tray icon is visible after a delay."""
        if not hasattr(self, 'tray_icon') or self.tray_icon is None:
            return
            
        if not self.tray_icon.isVisible():
            logger.warning("Tray icon still not visible, trying to show again")
            self.tray_icon.show()
            
            # If still not visible, try with a default icon
            if not self.tray_icon.isVisible():
                from PyQt5.QtWidgets import QStyle
                default_icon = self.app.style().standardIcon(QStyle.SP_ComputerIcon)
                self.tray_icon.setIcon(default_icon)
                self.tray_icon.show()
