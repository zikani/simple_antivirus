"""Main application window with sidebar navigation."""

from PyQt5.QtCore import Qt, QSize
from PyQt5.QtGui import QCursor, QIcon
from PyQt5.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from sentinel.core import Database
from sentinel.core.constants import (
    BG,
    BG_ELEVATED,
    FONT_DISPLAY,
    LINE,
    LINE_STRONG,
    MINT,
    MINT_DIM,
    TEXT,
    TEXT_DIM,
    TEXT_FAINT,
)
from sentinel.core.logger import ActivityLogger
from sentinel.core.modules import ModuleManager
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.scanner import ScanEngine
from sentinel.core.settings import SettingsStore
from sentinel.ui.styles import STYLESHEET
from sentinel.ui.widgets.placeholder_page import PlaceholderPage

# Import icon loader
import sys
from pathlib import Path
ASSETS_DIR = Path(__file__).parent.parent.parent / "assets"

# Color name mapping for icon loader
HEX_TO_COLOR_NAME = {
    "#1FE3A8": "mint",
    "#4C8DFF": "blue", 
    "#FFB238": "amber",
    "#FF5266": "coral",
    "#E7EDF5": "text",
    "#8C9BB3": "dim",
    "#5C6B82": "faint",
    "#062017": "dark",
    "#FFFFFF": "white",
}

if ASSETS_DIR.exists():
    sys.path.insert(0, str(ASSETS_DIR))
    try:
        from icons_loader import get_icon
    except ImportError:
        get_icon = None
else:
    get_icon = None


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Sentinel — Security Dashboard")
        self.resize(1280, 840)
        self.setStyleSheet(STYLESHEET)

        self.db = Database()
        self.settings = SettingsStore()
        self.logger = ActivityLogger(self.db)
        self.quarantine = QuarantineManager(self.db)
        self.modules = ModuleManager(self.settings)
        
        self.scan_engine: ScanEngine | None = None
        self.sidebar_collapsed = False
        
        # System tray setup
        self._setup_system_tray()

        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self.sidebar = self._build_sidebar()
        root_layout.addWidget(self.sidebar)

        self.stack = QStackedWidget()
        root_layout.addWidget(self.stack, 1)

        self.pages = {}
        self._init_pages()
        
        # Handle close event to minimize to tray
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowCloseButtonHint)

    def _build_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(236)
        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(16, 24, 16, 20)
        lay.setSpacing(2)

        brand_row = QHBoxLayout()
        if get_icon:
            brand_icon = QLabel()
            brand_icon.setPixmap(get_icon("shield_check", "mint", 24).pixmap(24, 24))
        else:
            brand_icon = QLabel("🛡")
            brand_icon.setStyleSheet(f"font-size: 24px; color: {MINT}; background: transparent;")
        brand_name = QLabel("Sentinel.")
        brand_name.setObjectName("brand")
        brand_row.addWidget(brand_icon)
        brand_row.addWidget(brand_name)
        brand_row.addStretch()
        brand_wrap = QWidget()
        brand_wrap.setLayout(brand_row)
        self.brand_wrap = brand_wrap
        lay.addWidget(brand_wrap)
        lay.addSpacing(24)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)

        def add_group_label(text):
            lbl = QLabel(text.upper())
            lbl.setObjectName("navGroupLabel")
            lay.addWidget(lbl)

        def add_nav_item(icon_name, text, badge=None, checked=False, page_id=None):
            btn = QPushButton(text)
            btn.setProperty("class", "navItem")
            btn.setCheckable(True)
            btn.setChecked(checked)
            btn.setCursor(QCursor(Qt.PointingHandCursor))
            btn.setStyleSheet("")
            if get_icon and icon_name:
                btn.setIcon(get_icon(icon_name, "dim", 24))
                btn.setIconSize(QSize(24, 24))
            if page_id:
                btn.clicked.connect(lambda: self._navigate_to(page_id))
            self.nav_group.addButton(btn)
            lay.addWidget(btn)
            return btn

        self.nav_buttons = {}
        
        add_group_label("Overview")
        self.nav_buttons["status"] = add_nav_item("shield_check", "Status", checked=True, page_id="status")
        self.nav_buttons["scans"] = add_nav_item("search", "Scans", page_id="scans")
        self.nav_buttons["quarantine"] = add_nav_item("virus", "Quarantine", page_id="quarantine")
        lay.addSpacing(14)

        add_group_label("Protection")
        self.nav_buttons["firewall"] = add_nav_item("firewall", "Firewall", page_id="firewall")
        self.nav_buttons["performance"] = add_nav_item("behavior_shield", "Performance", page_id="performance")
        self.nav_buttons["privacy"] = add_nav_item("privacy_lock", "Privacy", page_id="privacy")
        self.nav_buttons["vpn"] = add_nav_item("shield_plain", "VPN", page_id="vpn")
        lay.addSpacing(14)

        add_group_label("General")
        self.nav_buttons["settings"] = add_nav_item("settings_gear", "Settings", page_id="settings")

        # Add toggle button at bottom
        toggle_btn = QPushButton()
        toggle_btn.setProperty("class", "navItem")
        toggle_btn.setCheckable(False)
        toggle_btn.setCursor(QCursor(Qt.PointingHandCursor))
        if get_icon:
            toggle_btn.setIcon(get_icon("chevron_right", "dim", 24))
            toggle_btn.setIconSize(QSize(24, 24))
        toggle_btn.clicked.connect(self._toggle_sidebar)
        self.toggle_btn = toggle_btn
        lay.addWidget(toggle_btn)
        lay.addStretch()

        plan_card = QFrame()
        plan_card.setObjectName("planCard")
        pc_lay = QVBoxLayout(plan_card)
        pc_lay.setContentsMargins(14, 14, 14, 14)
        pc_lay.setSpacing(4)
        plan_name = QLabel("Free Plan")
        plan_name.setObjectName("planName")
        plan_desc = QLabel("Upgrade to Premium for ransomware shield and automatic updates.")
        plan_desc.setObjectName("planDesc")
        plan_desc.setWordWrap(True)
        upgrade_btn = QPushButton("Upgrade")
        upgrade_btn.setObjectName("upgradeBtn")
        upgrade_btn.setCursor(QCursor(Qt.PointingHandCursor))
        pc_lay.addWidget(plan_name)
        pc_lay.addWidget(plan_desc)
        pc_lay.addSpacing(4)
        pc_lay.addWidget(upgrade_btn)
        lay.addWidget(plan_card)
        self.plan_card = plan_card

        return sidebar

    def _init_pages(self):
        from sentinel.ui.pages.status_page import StatusPage
        from sentinel.ui.pages.scans_page import ScansPage
        from sentinel.ui.pages.quarantine_page import QuarantinePage
        from sentinel.ui.pages.settings_page import SettingsPage
        from sentinel.ui.pages.firewall_page import FirewallPage
        from sentinel.ui.pages.performance_page import PerformancePage
        from sentinel.ui.pages.privacy_page import PrivacyPage
        from sentinel.ui.pages.vpn_page import VPNPage

        self.pages["status"] = StatusPage(self)
        self.pages["scans"] = ScansPage(self)
        self.pages["quarantine"] = QuarantinePage(self)
        self.pages["settings"] = SettingsPage(self)
        self.pages["firewall"] = FirewallPage(self)
        self.pages["performance"] = PerformancePage(self)
        self.pages["privacy"] = PrivacyPage(self)
        self.pages["vpn"] = VPNPage(self)

        for page_id, page in self.pages.items():
            self.stack.addWidget(page)

        self._update_quarantine_badge()

    def _navigate_to(self, page_id: str):
        if page_id in self.pages:
            self.stack.setCurrentWidget(self.pages[page_id])
            for btn_id, btn in self.nav_buttons.items():
                btn.setChecked(btn_id == page_id)

    def _toggle_sidebar(self):
        self.sidebar_collapsed = not self.sidebar_collapsed
        if self.sidebar_collapsed:
            self.sidebar.setFixedWidth(64)
            # Hide labels and show only icons
            for btn in self.nav_buttons.values():
                btn.setText("")
            # Hide brand name
            self.brand_wrap.findChild(QLabel, "brand").hide()
            # Hide group labels
            for child in self.sidebar.findChildren(QLabel):
                if child.property("class") == "navGroupLabel":
                    child.hide()
            # Hide plan card
            self.plan_card.hide()
            # Change toggle icon
            if get_icon:
                self.toggle_btn.setIcon(get_icon("chevron_right", "dim", 24))
        else:
            self.sidebar.setFixedWidth(236)
            # Show labels
            self.nav_buttons["status"].setText("Status")
            self.nav_buttons["scans"].setText("Scans")
            self.nav_buttons["quarantine"].setText("Quarantine")
            self.nav_buttons["firewall"].setText("Firewall")
            self.nav_buttons["performance"].setText("Performance")
            self.nav_buttons["privacy"].setText("Privacy")
            self.nav_buttons["vpn"].setText("VPN")
            self.nav_buttons["settings"].setText("Settings")
            # Show brand name
            self.brand_wrap.findChild(QLabel, "brand").show()
            # Show group labels
            for child in self.sidebar.findChildren(QLabel):
                if child.property("class") == "navGroupLabel":
                    child.show()
            # Show plan card
            self.plan_card.show()
            # Change toggle icon
            if get_icon:
                self.toggle_btn.setIcon(get_icon("chevron_right", "dim", 24))

    def update_quarantine_badge(self):
        count = self.quarantine.get_count()
        btn = self.nav_buttons.get("quarantine")
        if btn:
            text = "Quarantine"
            if count > 0:
                text += f" ({count})"
            btn.setText(text if not self.sidebar_collapsed else "")

    def _setup_system_tray(self):
        """Setup system tray icon and menu."""
        self.tray_icon = QSystemTrayIcon(self)
        
        # Create tray icon
        if get_icon:
            tray_pixmap = get_icon("shield_check", "mint", 32).pixmap(32, 32)
            tray_icon = QIcon(tray_pixmap)
        else:
            # Fallback to simple icon
            tray_icon = self.style().standardIcon(self.style().SP_ComputerIcon)
        
        self.tray_icon.setIcon(tray_icon)
        
        # Create context menu
        tray_menu = self._build_tray_menu()
        self.tray_icon.setContextMenu(tray_menu)
        
        # Handle tray icon activation
        self.tray_icon.activated.connect(self._on_tray_activated)
        
        # Show tray icon
        self.tray_icon.show()
        
        # Show tooltip
        self.tray_icon.setToolTip("Sentinel Antivirus - Protected")
    
    def _build_tray_menu(self):
        """Build system tray context menu."""
        from PyQt5.QtWidgets import QMenu, QAction
        
        menu = QMenu()
        
        # Show/Hide window
        self.show_action = QAction("Show Sentinel", self)
        self.show_action.triggered.connect(self._show_window)
        menu.addAction(self.show_action)
        
        menu.addSeparator()
        
        # Quick scan
        quick_scan_action = QAction("Quick Scan", self)
        quick_scan_action.triggered.connect(self._tray_quick_scan)
        menu.addAction(quick_scan_action)
        
        menu.addSeparator()
        
        # Protection status
        self.protection_action = QAction("Protection: ON", self)
        self.protection_action.setCheckable(True)
        self.protection_action.setChecked(True)
        self.protection_action.triggered.connect(self._toggle_protection)
        menu.addAction(self.protection_action)
        
        menu.addSeparator()
        
        # Quit
        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(self._quit_application)
        menu.addAction(quit_action)
        
        return menu
    
    def _on_tray_activated(self, reason):
        """Handle tray icon activation."""
        if reason == QSystemTrayIcon.Trigger:
            # Single click - toggle window visibility
            if self.isVisible():
                self.hide()
                self.show_action.setText("Show Sentinel")
            else:
                self._show_window()
        elif reason == QSystemTrayIcon.DoubleClick:
            # Double click - always show
            self._show_window()
    
    def _show_window(self):
        """Show the main window."""
        self.showNormal()
        self.activateWindow()
        self.raise_()
        self.show_action.setText("Hide Sentinel")
    
    def _hide_window(self):
        """Hide the main window."""
        self.hide()
        self.show_action.setText("Show Sentinel")
    
    def _tray_quick_scan(self):
        """Start quick scan from tray."""
        self._navigate_to("status")
        self._show_window()
        # Trigger quick scan on status page
        status_page = self.pages.get("status")
        if status_page and hasattr(status_page, '_start_quick_scan'):
            status_page._start_quick_scan()
    
    def _toggle_protection(self, enabled):
        """Toggle protection modules."""
        if enabled:
            self.protection_action.setText("Protection: ON")
            self.tray_icon.setToolTip("Sentinel Antivirus - Protected")
            # Enable all modules
            for module_name in self.modules.modules:
                self.modules.set_enabled(module_name, True)
        else:
            self.protection_action.setText("Protection: OFF")
            self.tray_icon.setToolTip("Sentinel Antivirus - Unprotected")
            # Disable all modules
            for module_name in self.modules.modules:
                self.modules.set_enabled(module_name, False)
        
        # Log the action
        status = "enabled" if enabled else "disabled"
        self.logger.log("INFO", f"Protection {status} from system tray")
    
    def _quit_application(self):
        """Quit the application."""
        self.tray_icon.hide()
        self.close()
    
    def closeEvent(self, event):
        """Handle close event - minimize to tray instead of closing."""
        if self.tray_icon.isVisible():
            self._hide_window()
            event.ignore()
        else:
            event.accept()
    
    def _update_quarantine_badge(self):
        self.update_quarantine_badge()
