"""
Main window for the SecureShield Antivirus GUI application.
"""

import os
import platform
import logging
import time
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple

# Qt imports
from PyQt5.QtCore import Qt, QSize, QTimer, QPoint, QRect, QRectF, QPropertyAnimation, QEasingCurve, QTime
from PyQt5.QtGui import QPainter, QColor, QFont, QPen, QBrush, QPainterPath, QFontMetrics, QIcon, QPixmap
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QTabWidget, QFormLayout, QCheckBox, 
    QComboBox, QGroupBox, QMessageBox, QProgressBar, QTextEdit,
    QListWidget, QListWidgetItem, QStyle, QStatusBar, QSizePolicy,
    QSpacerItem, QFrame, QStackedWidget, QGraphicsDropShadowEffect,
    QStyleOption, QSizeGrip, QFileDialog, QTreeWidget, QTreeWidgetItem,
    QHeaderView, QLineEdit, QScrollArea, QGridLayout
)

# Local imports
from .system_tray import SystemTray

# Local imports
from app.core.config import COLORS, WINDOW, RECENT_SCANS, SIDEBAR, NAV_ITEMS
from app.resources import icons
from .settings_tab import SettingsTab
from .scan_tab import ScanTab
from .quarantine_tab import QuarantineTab
from .updates_tab import UpdatesTab
from .widgets import StatCard, RecentScansWidget, SystemStatusWidget, ResourceUsageBar, DonutChart, ScanResultItem
from .custom_widgets import SidebarButton, RoundedButton
from app.core.threads import SystemMonitor, ScanThread

# Set up logging
logger = logging.getLogger(__name__)

# Alias colors for backward compatibility
BACKGROUND_LIGHT = COLORS['background_light']
CARD_BACKGROUND = COLORS['card_background']
TEXT_PRIMARY = COLORS['text_primary']
TEXT_SECONDARY = COLORS['text_secondary']
PRIMARY_COLOR = COLORS['primary']
SUCCESS_COLOR = COLORS['success']
WARNING_COLOR = COLORS['warning']
DANGER_COLOR = COLORS['danger']
BORDER_COLOR = COLORS['border']

class MainWindow(QMainWindow):
    """Main application window for SecureShield Antivirus."""
    
    # Class-level recent scans data
    recent_scans = RECENT_SCANS
    
    def __init__(self):
        super().__init__()
        
        # Remove default title bar
        self.setWindowFlags(Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        
        # Window properties
        self.setWindowTitle(WINDOW['title'])
        
        # Set minimum size to prevent window from being too small when restored
        self.setMinimumSize(WINDOW['min_width'], WINDOW['min_height'])
        
        # Variables for window dragging
        self.draggable = True
        self.dragging = False
        self.offset = None
        
        # Initialize UI
        self.setup_ui()
        
        # Initialize system tray
        self.setup_system_tray()
        
        # Show maximized after UI is set up
        self.showMaximized()
        
        # Initialize system monitor
        self.system_monitor = SystemMonitor()
        self.system_monitor.stats_updated.connect(self.update_system_stats)
        self.system_monitor.start()
        
        # Scan thread
        self.scan_thread = None
        self.scan_in_progress = False
        self.scan_start_time = 0
    
    def setup_ui(self):
        """Set up the main window UI."""
        # Main widget and layout
        main_widget = QWidget()
        main_layout = QHBoxLayout(main_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Set the main widget
        self.setCentralWidget(main_widget)
        
        # Create sidebar
        self.setup_sidebar()
        main_layout.addWidget(self.sidebar)
        
        # Create main content area
        self.setup_main_content()
        main_layout.addWidget(self.main_content, 1)
        
        # Apply styles
        self.apply_styles()
    
    def apply_styles(self):
        """Apply styles to the application."""
        # Set application-wide styles
        self.setStyleSheet("""
            QMainWindow {
                background-color: #f5f7fa;
                color: #333333;
            }
            
            QPushButton {
                background-color: #4a90e2;
                color: white;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
                font-size: 14px;
            }
            
            QPushButton:hover {
                background-color: #3a7bc8;
            }
            
            QPushButton:disabled {
                background-color: #cccccc;
                color: #666666;
            }
            
            QLineEdit, QComboBox, QTextEdit, QSpinBox, QDoubleSpinBox, QDateEdit, QTimeEdit, QDateTimeEdit {
                border: 1px solid #d1d5da;
                border-radius: 4px;
                padding: 6px 12px;
                min-height: 32px;
                background-color: white;
            }
            
            QLabel {
                color: #333333;
            }
            
            QGroupBox {
                border: 1px solid #d1d5da;
                border-radius: 4px;
                margin-top: 20px;
                padding-top: 10px;
            }
            
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
                background-color: white;
            }
        """)
    
    def setup_sidebar(self):
        """Set up the sidebar navigation."""
        self.sidebar = QWidget()
        self.sidebar.setFixedWidth(SIDEBAR['width'])
        self.sidebar.setStyleSheet(f"background-color: {SIDEBAR['background']};")
        
        layout = QVBoxLayout(self.sidebar)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # App logo and title
        header = QWidget()
        header.setFixedHeight(SIDEBAR['header']['height'])
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(
            SIDEBAR['header']['padding'], 
            0, 
            SIDEBAR['header']['padding'] // 2, 
            0
        )
        
        # App logo
        logo = QLabel()
        logo_size = SIDEBAR['header']['logo_size']
        logo.setFixedSize(logo_size, logo_size)
        logo.setStyleSheet(f"""
            background-color: #ffffff;
            border-radius: {logo_size // 2}px;
            padding: {logo_size // 8}px;
        """)
        
        # Create a shield icon using QPainter
        icon_size = int(logo_size * 0.75)  # 75% of logo size
        pixmap = QPixmap(icon_size, icon_size)
        pixmap.fill(Qt.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        
        # Draw shield
        path = QPainterPath()
        center_x = icon_size // 2
        path.moveTo(center_x, icon_size * 0.17)  # 5/30
        path.lineTo(icon_size * 0.17, icon_size * 0.33)  # 5/30, 10/30
        path.lineTo(icon_size * 0.17, icon_size * 0.57)  # 5/30, 17/30
        path.cubicTo(
            icon_size * 0.17, icon_size * 0.73,  # 5/30, 22/30
            center_x, icon_size * 0.9,  # 15/30, 27/30
            center_x, icon_size * 0.9  # 15/30, 27/30
        )
        path.cubicTo(
            center_x, icon_size * 0.9,  # 15/30, 27/30
            icon_size * 0.83, icon_size * 0.73,  # 25/30, 22/30
            icon_size * 0.83, icon_size * 0.57  # 25/30, 17/30
        )
        path.lineTo(icon_size * 0.83, icon_size * 0.33)  # 25/30, 10/30
        path.closeSubpath()
        
        painter.setPen(QPen(QColor(PRIMARY_COLOR), 2))
        painter.setBrush(QColor(PRIMARY_COLOR).lighter(180))
        painter.drawPath(path)
        
        # Draw checkmark
        painter.setPen(QPen(QColor("#ffffff"), 2))
        painter.drawLine(
            int(icon_size * 0.4),  # 12/30
            int(icon_size * 0.5),  # 15/30
            int(icon_size * 0.5),  # 15/30
            int(icon_size * 0.6)   # 18/30
        )
        painter.drawLine(
            int(icon_size * 0.5),  # 15/30
            int(icon_size * 0.6),  # 18/30
            int(icon_size * 0.67),  # 20/30
            int(icon_size * 0.43)  # 13/30
        )
        
        painter.end()
        logo.setPixmap(pixmap)
        
        # App title
        title = QLabel("SecureShield")
        title.setStyleSheet(f"""
            font-size: {SIDEBAR['header']['title_font_size']};
            font-weight: bold;
            color: {SIDEBAR['header']['title_color']};
            margin-left: {SIDEBAR['header']['title_margin_left']};
        """)
        
        header_layout.addWidget(logo)
        header_layout.addWidget(title)
        header_layout.addStretch()
        
        # Navigation menu
        nav_widget = QWidget()
        nav_layout = QVBoxLayout(nav_widget)
        nav_layout.setContentsMargins(
            SIDEBAR['nav']['padding'],
            SIDEBAR['nav']['padding'] * 2,
            SIDEBAR['nav']['padding'],
            SIDEBAR['nav']['padding'] * 2
        )
        nav_layout.setSpacing(SIDEBAR['nav']['spacing'])
        
        # Navigation buttons
        self.nav_buttons = {}
        
        for item in NAV_ITEMS:
            btn = SidebarButton(
                item['text'], 
                item['icon'], 
                is_active=item['default_active']
            )
            btn.clicked.connect(lambda checked, k=item['key']: self.on_nav_clicked(k))
            nav_layout.addWidget(btn)
            self.nav_buttons[item['key']] = btn
        
        nav_layout.addStretch()
        
        # Protection status
        status_widget = QWidget()
        status_widget.setStyleSheet(f"""
            background-color: {SIDEBAR['status']['background']};
            border-radius: {SIDEBAR['status']['border_radius']};
            padding: {SIDEBAR['status']['padding']};
            margin: {SIDEBAR['status']['margin']};
        """)
        
        status_layout = QVBoxLayout(status_widget)
        status_layout.setContentsMargins(0, 0, 0, 0)
        status_layout.setSpacing(15)
        
        status_title = QLabel("Protection Status")
        status_title.setStyleSheet(f"""
            font-weight: bold;
            color: {COLORS[SIDEBAR['status']['title_color']]};
            font-size: {SIDEBAR['status']['title_font_size']};
        """)
        
        status_layout.addWidget(status_title)
        
        # Status items
        for item in SIDEBAR['status']['items']:
            item_widget = QWidget()
            item_layout = QHBoxLayout(item_widget)
            item_layout.setContentsMargins(0, 0, 0, 0)
            item_layout.setSpacing(10)
            
            dot = QLabel()
            dot_size = SIDEBAR['status']['dot_size']
            dot.setFixedSize(dot_size, dot_size)
            dot.setStyleSheet(f"""
                background-color: {item['color']};
                border-radius: {dot_size // 2}px;
            """)
            
            label = QLabel(item['text'])
            label.setStyleSheet(f"""
                color: {COLORS['text_primary']};
                font-size: {SIDEBAR['status']['item_font_size']};
            """)
            
            status_label = QLabel(item['status'])
            status_label.setStyleSheet(f"""
                color: {item['color']};
                font-size: {SIDEBAR['status']['status_font_size']};
            """)
            
            item_layout.addWidget(dot)
            item_layout.addWidget(label)
            item_layout.addStretch()
            item_layout.addWidget(status_label)
            
            status_layout.addWidget(item_widget)
        
        # Add widgets to sidebar layout
        layout.addWidget(header)
        layout.addWidget(nav_widget, 1)
        layout.addWidget(status_widget)
    
    def setup_main_content(self):
        """Set up the main content area."""
        self.main_content = QWidget()
        self.main_content.setStyleSheet(f"background-color: {BACKGROUND_LIGHT};")
        
        layout = QVBoxLayout(self.main_content)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Title bar
        title_bar = QWidget()
        title_bar.setFixedHeight(40)  # Reduced height for a more compact title bar
        title_bar.setStyleSheet(f"""
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                     stop:0 #2962ff, stop:1 #1565c0);
            border-top-left-radius: 10px;
            border-top-right-radius: 10px;
        """)
        
        title_layout = QHBoxLayout(title_bar)
        title_layout.setContentsMargins(30, 0, 30, 0)
        
        # Page title
        self.page_title = QLabel("Scan")
        self.page_title.setStyleSheet("""
            color: white;
            font-size: 18px;
            font-weight: bold;
        """)
        
        # Window controls
        controls = QHBoxLayout()
        controls.setSpacing(10)
        
        # Minimize button
        self.minimize_btn = QPushButton("—")
        self.minimize_btn.setFixedSize(20, 20)
        self.minimize_btn.setStyleSheet("""
            QPushButton {
                background-color: #4caf50;
                color: white;
                border: 1px solid rgba(255, 255, 255, 0.3);
                border-radius: 10px;
                font-size: 10px;
                font-weight: bold;
                padding: 0;
            }
            QPushButton:hover {
                background-color: #43a047;
            }
        """)
        self.minimize_btn.clicked.connect(self.showMinimized)
        
        # Maximize/Restore button
        self.maximize_btn = QPushButton("□")
        self.maximize_btn.setFixedSize(20, 20)
        self.maximize_btn.setStyleSheet("""
            QPushButton {
                background-color: #ffeb3b;
                color: white;
                border: 1px solid rgba(255, 255, 255, 0.3);
                border-radius: 10px;
                font-size: 10px;
                font-weight: bold;
                padding: 0;
            }
            QPushButton:hover {
                background-color: #fdd835;
            }
        """)
        self.maximize_btn.clicked.connect(self.toggle_maximize)
        
        # Close button
        self.close_btn = QPushButton("✕")
        self.close_btn.setFixedSize(20, 20)
        self.close_btn.setStyleSheet("""
            QPushButton {
                background-color: #f44336;
                color: white;
                border: 1px solid rgba(255, 255, 255, 0.3);
                border-radius: 10px;
                font-size: 10px;
                font-weight: bold;
                padding: 0;
            }
            QPushButton:hover {
                background-color: #e53935;
            }
        """)
        self.close_btn.clicked.connect(self.close)
        
        controls.addWidget(self.minimize_btn)
        controls.addWidget(self.maximize_btn)
        controls.addWidget(self.close_btn)
        
        title_layout.addWidget(self.page_title)
        title_layout.addStretch()
        title_layout.addLayout(controls)
        
        # Content area
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(20, 20, 20, 20)
        content_layout.setSpacing(20)
        
        # Scan type tabs
        self.scan_tabs = QTabWidget()
        self.scan_tabs.setStyleSheet("""
            QTabBar::tab {
                background: #f5f7fa;
                color: #757575;
                padding: 15px 25px;
                border: none;
                font-weight: 500;
            }
            QTabBar::tab:selected {
                background: white;
                color: #2962ff;
                font-weight: bold;
                border-bottom: 3px solid #2962ff;
            }
            QTabBar::tab:!selected {
                margin-top: 2px;
            }
            QTabWidget::pane {
                border: none;
                background: transparent;
            }
        """)
        
        # Add scan type tabs
        self.tab_widgets = {}
        
        # Setup Dashboard tab
        dashboard_tab = QWidget()
        self.setup_dashboard_tab(dashboard_tab)
        self.scan_tabs.addTab(dashboard_tab, "Dashboard")
        self.tab_widgets["Dashboard"] = dashboard_tab
        
        # Setup Quick Scan tab
        quick_scan_tab = ScanTab("Quick Scan")
        quick_scan_tab.scan_started.connect(self.on_scan_started)
        quick_scan_tab.scan_stopped.connect(self.on_scan_stopped)
        self.scan_tabs.addTab(quick_scan_tab, "Quick Scan")
        self.tab_widgets["Quick Scan"] = quick_scan_tab
        
        # Setup Full Scan tab
        full_scan_tab = ScanTab("Full Scan")
        full_scan_tab.scan_started.connect(self.on_scan_started)
        full_scan_tab.scan_stopped.connect(self.on_scan_stopped)
        self.scan_tabs.addTab(full_scan_tab, "Full Scan")
        self.tab_widgets["Full Scan"] = full_scan_tab
        
        # Setup Custom Scan tab
        custom_scan_tab = ScanTab("Custom Scan")
        custom_scan_tab.scan_started.connect(self.on_scan_started)
        custom_scan_tab.scan_stopped.connect(self.on_scan_stopped)
        self.scan_tabs.addTab(custom_scan_tab, "Custom Scan")
        self.tab_widgets["Custom Scan"] = custom_scan_tab
        
        # Setup Quarantine tab
        quarantine_tab = QuarantineTab()
        self.scan_tabs.addTab(quarantine_tab, "Quarantine")
        self.tab_widgets["Quarantine"] = quarantine_tab
        
        # Setup Updates tab
        updates_tab = UpdatesTab()
        self.scan_tabs.addTab(updates_tab, "Updates")
        self.tab_widgets["Updates"] = updates_tab
        
        # Setup Settings tab
        self.settings_tab = SettingsTab()
        self.settings_tab.settings_saved.connect(self.save_settings)
        self.scan_tabs.addTab(self.settings_tab, "Settings")
        self.tab_widgets["Settings"] = self.settings_tab
        
        # Connect tab change signal
        self.scan_tabs.currentChanged.connect(self.on_tab_changed)
        
        # Add widgets to content layout
        content_layout.addWidget(self.scan_tabs)
        
        # Add to main layout
        layout.addWidget(title_bar)
        layout.addWidget(content, 1)
    
    def setup_system_tray(self):
        """Set up the system tray icon and menu."""
        import logging
        import sys
        from PyQt5.QtWidgets import QSystemTrayIcon, QApplication
        
        logger = logging.getLogger(__name__)
        
        try:
            logger.debug("Initializing system tray...")
            
            # Ensure QApplication instance exists
            app = QApplication.instance()
            if app is None:
                logger.debug("Creating QApplication instance")
                app = QApplication(sys.argv)
            
            # Set application name and organization
            app.setApplicationName("SecureShield Antivirus")
            app.setOrganizationName("SecureShield")
            app.setQuitOnLastWindowClosed(False)
            
            # Check if system tray is available
            if not QSystemTrayIcon.isSystemTrayAvailable():
                logger.warning("System tray is not available on this system")
                return
                
            # Create system tray
            logger.debug("Creating SystemTray instance")
            self.tray = SystemTray(self)
            
            # Connect signals
            self.tray.show_window.connect(self.showNormal)
            self.tray.start_quick_scan.connect(self.on_start_quick_scan)
            self.tray.check_updates.connect(self.on_check_updates)
            self.tray.show_quarantine.connect(self.on_show_quarantine)
            self.tray.toggle_protection.connect(self.toggle_real_time_protection)
            self.tray.show_settings.connect(self.on_show_settings)
            self.tray.exit_app.connect(self.close)
            
            # Initialize protection status
            if hasattr(self, 'settings_tab') and hasattr(self.settings_tab, 'real_time_protection'):
                self.tray.update_protection_status(self.settings_tab.real_time_protection.isChecked())
            
            # Check if tray icon is visible
            if hasattr(self, 'tray') and hasattr(self.tray, 'is_visible'):
                if not self.tray.is_visible():
                    logger.warning("Tray icon is not visible after initialization")
                else:
                    logger.info("System tray initialized successfully")
            else:
                logger.error("Failed to verify tray icon visibility")
            
        except Exception as e:
            logger.error(f"Failed to initialize system tray: {str(e)}", exc_info=True)
    
    def on_start_quick_scan(self):
        """Handle quick scan from system tray."""
        if hasattr(self, 'scan_tabs') and hasattr(self.scan_tabs, 'setCurrentIndex'):
            self.scan_tabs.setCurrentIndex(1)
            if hasattr(self, 'quick_scan_tab') and hasattr(self.quick_scan_tab, 'start_scan'):
                self.quick_scan_tab.start_scan()
    
    def on_check_updates(self):
        """Handle check for updates from system tray."""
        if hasattr(self, 'scan_tabs') and hasattr(self.scan_tabs, 'setCurrentIndex'):
            self.scan_tabs.setCurrentIndex(5)  # Updates tab
            if hasattr(self, 'updates_tab') and hasattr(self.updates_tab, 'check_for_updates'):
                self.updates_tab.check_for_updates()
    
    def on_show_quarantine(self):
        """Handle show quarantine from system tray."""
        if hasattr(self, 'scan_tabs') and hasattr(self.scan_tabs, 'setCurrentIndex'):
            self.scan_tabs.setCurrentIndex(4)  # Quarantine tab
    
    def on_show_settings(self):
        """Handle show settings from system tray."""
        if hasattr(self, 'scan_tabs') and hasattr(self.scan_tabs, 'setCurrentIndex'):
            self.scan_tabs.setCurrentIndex(6)  # Settings tab
    
    def toggle_real_time_protection(self, checked):
        """Toggle real-time protection and update UI."""
        if hasattr(self, 'settings_tab') and hasattr(self.settings_tab, 'real_time_protection'):
            self.settings_tab.real_time_protection.setChecked(checked)
            self.settings_tab.save_settings()
            
            # Show notification
            msg = "Real-time protection enabled" if checked else "Real-time protection disabled"
            self.tray.show_message("Protection Status", msg)
    
    def show_tray_message(self, title, message):
        """Show a system tray notification."""
        if hasattr(self, 'tray'):
            self.tray.show_message(title, message)
    
    def save_settings(self, settings=None):
        """Save the application settings."""
        if settings is None:
            # For backward compatibility
            settings = {
                'auto_start': True,
                'auto_update': True,
                'sensitivity': 'Medium',
                'real_time_protection': True,
                'fs_protection': True,
                'network_protection': True
            }
        
        # Here you would typically save these settings to a config file
        logger.info("Saving settings: %s", settings)
        # For now, just show a message
        QMessageBox.information(self, "Settings Saved", "Your settings have been saved successfully!")
        
    def on_scan_started(self):
        """Handle scan started signal from scan tabs."""
        # Disable other scan tabs when a scan is in progress
        for tab_name, tab in self.tab_widgets.items():
            if tab_name not in ["Dashboard", "Settings", "Quarantine", "Updates"]:
                if tab != self.sender():
                    self.scan_tabs.setTabEnabled(
                        self.scan_tabs.indexOf(tab), False
                    )
    def on_scan_stopped(self):
        """Handle scan stopped signal from scan tabs."""
        # Re-enable all scan tabs
        for tab_name, tab in self.tab_widgets.items():
            if tab_name not in ["Dashboard", "Settings", "Quarantine", "Updates"]:
                self.scan_tabs.setTabEnabled(
                    self.scan_tabs.indexOf(tab), True
                )

    def setup_dashboard_tab(self, parent):
        """Set up the Dashboard tab content."""
        layout = QVBoxLayout(parent)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(20)

        # Welcome card
        welcome_card = QWidget()
        welcome_card.setStyleSheet(f"""
            background-color: {CARD_BACKGROUND};
            border-radius: 10px;
            border: 1px solid {BORDER_COLOR};
            padding: 20px;
        """)

        welcome_layout = QHBoxLayout(welcome_card)

        # Welcome text
        welcome_text = QLabel("""
            <h2>Welcome to SecureShield Antivirus</h2>
            <p>Your system is protected. Last scan: {}</p>
        """.format(self.recent_scans[0]['date']))
        welcome_text.setStyleSheet(f"color: {TEXT_PRIMARY};")
        welcome_text.setWordWrap(True)

        # Quick scan button
        quick_scan_btn = RoundedButton("Run Quick Scan", bg_color=PRIMARY_COLOR)
        quick_scan_btn.clicked.connect(lambda: self.scan_tabs.setCurrentIndex(1))  # Switch to Quick Scan tab

        welcome_layout.addWidget(welcome_text, 1)
        welcome_layout.addWidget(quick_scan_btn, 0, Qt.AlignRight | Qt.AlignVCenter)

        layout.addWidget(welcome_card)

        # Stats row
        stats_row = QHBoxLayout()
        stats_row.setSpacing(20)

        # Protection status
        protection_card = StatCard(
            "Protection Status", 
            "Active", 
            "All shields are enabled",
            "#4caf50",
            self
        )

        # Last scan
        last_scan_card = StatCard(
            "Last Scan", 
            self.recent_scans[0]['date'], 
            f"{self.recent_scans[0]['type']} - {self.recent_scans[0]['threats']} threats found",
            PRIMARY_COLOR,
            self
        )

        # Database status
        db_card = StatCard(
            "Virus Database", 
            "Up to date", 
            "Last updated: Today",
            "#9c27b0",
            self
        )

        stats_row.addWidget(protection_card)
        stats_row.addWidget(last_scan_card)
        stats_row.addWidget(db_card)
        layout.addLayout(stats_row)

        # Recent scans and system status
        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(20)

        # Recent scans
        recent_scans = self.create_recent_scans_widget()
        bottom_row.addWidget(recent_scans, 1)

        # System status
        system_status = self.create_system_status_widget()
        bottom_row.addWidget(system_status, 1)

        layout.addLayout(bottom_row, 1)

    def create_recent_scans_widget(self):
        """Create and return the recent scans widget."""
        recent_scans = QWidget()
        recent_scans.setStyleSheet(f"""
            background-color: {CARD_BACKGROUND};
            border-radius: 10px;
            border: 1px solid {BORDER_COLOR};
        """)

        recent_layout = QVBoxLayout(recent_scans)
        recent_layout.setContentsMargins(20, 20, 20, 20)
        recent_layout.setSpacing(15)

        recent_title = QLabel("Recent Scans")
        recent_title.setStyleSheet(f"""
            font-size: 16px;
            font-weight: bold;
            color: {TEXT_PRIMARY};
            margin-bottom: 10px;
        """)
        recent_layout.addWidget(recent_title)

        # Add recent scans list
        for scan in self.recent_scans[:3]:  # Show only 3 most recent
            scan_widget = self.create_scan_item(scan)
            recent_layout.addWidget(scan_widget)


        return recent_scans

    def create_system_status_widget(self):
        """Create and return the system status widget."""
        self.system_status_widget = SystemStatusWidget(self)
        return self.system_status_widget

    def create_scan_item(self, scan):
        """Create a widget for a recent scan item."""
        status_color = "#4caf50" if scan['status'] == 'clean' else "#f44336"

        widget = QWidget()
        widget.setStyleSheet(f"""
            background-color: {CARD_BACKGROUND};
            border: 1px solid {BORDER_COLOR};
            border-radius: 8px;
            padding: 12px 15px;
        """)

        layout = QHBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)

        # Status indicator
        status = QLabel()
        status.setFixedSize(10, 10)
        status.setStyleSheet(f"""
            background-color: {status_color};
            border-radius: 5px;
        """)

        # Scan type
        scan_type = QLabel(scan['type'])
        scan_type.setStyleSheet(f"""
            font-weight: 500;
            color: {TEXT_PRIMARY};
            min-width: 100px;
        """)

        # Scan date
        scan_date = QLabel(scan['date'])
        scan_date.setStyleSheet(f"color: {TEXT_SECONDARY};")

        # Threats found
        threats_text = f"{scan['threats']} threat{'s' if scan['threats'] != 1 else ''} found"
        threats = QLabel(threats_text)
        threats.setStyleSheet(f"color: {status_color};")

        # Status text
        status_text = QLabel(scan['status'].capitalize())
        status_text.setStyleSheet(f"color: {status_color};")

        # Add widgets to layout
        layout.addWidget(status)
        layout.addWidget(scan_type)
        layout.addWidget(scan_date)
        layout.addStretch()
        layout.addWidget(threats)
        layout.addWidget(status_text)
        return widget

    def on_nav_clicked(self, key):
        """Handle navigation button clicks."""
        # Update button states
        for btn in self.nav_buttons.values():
            btn.is_active = False
            btn.setup_ui()

        # Set current button as active
        if key in self.nav_buttons:
            self.nav_buttons[key].is_active = True
            self.nav_buttons[key].setup_ui()

        # Update content based on navigation
        tab_index = {
            'dashboard': 0,
            'scan': 1,  # Quick Scan
            'quarantine': 4,
            'updates': 5,
            'settings': 6
        }.get(key, 0)

        self.scan_tabs.setCurrentIndex(tab_index)
        self.page_title.setText(key.capitalize())

    def update_system_stats(self, stats):
        """Update the system statistics display."""
        try:
            # Update system status widget if it exists
            if hasattr(self, 'system_status_widget') and self.system_status_widget:
                self.system_status_widget.update_stats(stats)
                
        except Exception as e:
            logger.error(f"Error updating system stats: {e}")
    
    def toggle_scan(self):
        """Start or stop a scan."""
        if self.scan_in_progress:
            self.stop_scan()
        else:
            self.start_scan()
            
    def on_tab_changed(self, index):
        """Handle tab changes."""
        tab_name = self.scan_tabs.tabText(index)
        self.page_title.setText(tab_name)
        
        # Update navigation button states
        nav_mapping = {
            'Dashboard': 'dashboard',
            'Quick Scan': 'scan',
            'Full Scan': 'scan',
            'Custom Scan': 'scan',
            'Quarantine': 'quarantine',
            'Updates': 'updates',
            'Settings': 'settings'
        }
        
        nav_key = nav_mapping.get(tab_name, 'dashboard')
        self.on_nav_clicked(nav_key)
    
    def start_scan(self):
        """Start a new scan."""
        self.scan_in_progress = True
        self.scan_btn.setText("STOP SCAN")
        self.scan_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {DANGER_COLOR};
                color: white;
                border-radius: 20px;
                padding: 8px 24px;
                font-weight: 600;
                font-size: 14px;
            }}
            QPushButton:hover {{
                background-color: #d32f2f;
            }}
        """)
        
        # Start scan in a separate thread
        self.scan_thread = ScanThread(scan_type="quick")
        self.scan_thread.progress_updated.connect(self.update_scan_progress)
        self.scan_thread.scan_finished.connect(self.on_scan_finished)
        self.scan_thread.start()
        
        # Update UI
        self.scan_start_time = time.time()
    
    def stop_scan(self):
        """Stop the current scan."""
        if self.scan_thread and self.scan_thread.isRunning():
            self.scan_thread.stop()
            self.scan_thread.wait()
        
        self.scan_in_progress = False
        self.scan_btn.setText("START SCAN")
        self.scan_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY_COLOR};
                color: white;
                border-radius: 20px;
                padding: 8px 24px;
                font-weight: 600;
                font-size: 14px;
            }}
            QPushButton:hover {{
                background-color: #1e4b9e;
            }}
        """)
    
    def update_scan_progress(self, progress, status):
        """Update the scan progress."""
        # Update scan status in tray
        if self.scan_status_action:
            self.scan_status_action.setVisible(True)
            self.scan_status_action.setText(f"Scan in Progress: {progress}%")
            self.scan_status_action.setIcon(icons.status('scan', 16, PRIMARY_COLOR))
    
    def on_scan_finished(self, results):
        """Handle scan completion."""
        self.scan_in_progress = False
        self.scan_btn.setText("START SCAN")
        self.scan_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY_COLOR};
                color: white;
                border-radius: 20px;
                padding: 8px 24px;
                font-weight: 600;
                font-size: 14px;
            }}
            QPushButton:hover {{
                background-color: #1e4b9e;
            }}
        """)
        
        # Update scan status
        threats_found = results.get('threats_found', 0)
        if self.scan_status_action:
            if threats_found > 0:
                self.scan_status_action.setText(f"Scan Complete: {threats_found} threat{'s' if threats_found != 1 else ''} found")
                self.scan_status_action.setIcon(icons.status('threat', 16, DANGER_COLOR))
            else:
                self.scan_status_action.setText("Scan Complete: System Clean")
                self.scan_status_action.setIcon(icons.status('success', 16, SUCCESS_COLOR))
                
            # Hide scan status after 10 seconds
            QTimer.singleShot(10000, lambda: self.scan_status_action.setVisible(False))
        
        # Show scan completion notification
        notification_title = "Scan Complete"
        notification_message = (
            f"No threats found." if threats_found == 0 else
            f"Found {threats_found} threat{'s' if threats_found != 1 else ''}!"
        )
        self.show_tray_message(notification_title, notification_message)
        
        # Add to recent scans
        if results.get('completed', False):
            scan_info = {
                'type': 'Quick Scan',
                'date': datetime.now().strftime("%b %d, %I:%M %p"),
                'threats': results.get('threats_found', 0),
                'status': 'warning' if results.get('threats_found', 0) > 0 else 'clean'
            }
            self.recent_scans.insert(0, scan_info)
            
        # Update UI
        # (Implementation depends on how you want to update the UI)
    
    def closeEvent(self, event):
        if hasattr(self, 'tray') and self.tray.is_visible() and not event.spontaneous():
            # Minimize to tray if closed from window controls
            event.ignore()
            self.hide()
            self.show_tray_message(
                "SecureShield Antivirus",
                "Application minimized to system tray. Double-click to restore."
            )
        else:
            # Stop the system monitor thread
            if hasattr(self, 'system_monitor'):
                self.system_monitor.stop()
                self.system_monitor.wait()
                
            # Stop any running scan
            if self.scan_in_progress and self.scan_thread:
                self.scan_thread.stop()
                self.scan_thread.wait()
                
            # Stop real-time protection threads
            for tab in self.tab_widgets.values():
                if hasattr(tab, 'scanner'):
                    try:
                        tab.scanner.realtime.stop_monitoring()
                        if hasattr(tab.scanner, '_executor'):
                            tab.scanner._executor.shutdown(wait=True)
                    except:
                        pass
                        
            # Clean up system tray
            if hasattr(self, 'tray'):
                self.tray.hide()
                
            event.accept()
    
    def toggle_maximize(self):
        if self.isMaximized():
            self.showNormal()
            self.maximize_btn.setText("□")
        else:
            self.showMaximized()
            self.maximize_btn.setText("❐")
    
    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton and self.draggable:
            self.dragging = True
            self.offset = event.globalPos() - self.pos()
            event.accept()
    
    def mouseMoveEvent(self, event):
        if self.dragging and self.offset is not None and not self.isMaximized():
            self.move(event.globalPos() - self.offset)
            event.accept()
    
    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.dragging = False
            self.offset = None





def main():
    """Main entry point for the application."""
    import sys
    
    # Enable high DPI scaling
    if hasattr(Qt, 'AA_EnableHighDpiScaling'):
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    if hasattr(Qt, 'AA_UseHighDpiPixmaps'):
        QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    
    app = QApplication(sys.argv)
    
    # Set application style
    app.setStyle('Fusion')
    
    # Create and show the main window
    window = MainWindow()
    window.show()
    
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()