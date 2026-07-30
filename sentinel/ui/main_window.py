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

    def _update_quarantine_badge(self):
        self.update_quarantine_badge()
