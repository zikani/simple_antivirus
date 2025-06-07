"""
GUI components for the SecureShield Antivirus application.
"""

from .main_window import MainWindow
from .scan_tab import ScanTab
from .settings_tab import SettingsTab
from .quarantine_tab import QuarantineTab
from .updates_tab import UpdatesTab
from .system_tray import SystemTray

__all__ = [
    'MainWindow',
    'ScanTab',
    'SettingsTab',
    'QuarantineTab',
    'UpdatesTab',
    'SystemTray'
]
