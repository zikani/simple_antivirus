"""Main application window with sidebar navigation."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import (
    QPoint,
    QSize,
    QTimer,
    Qt,
)
from PyQt6.QtGui import QAction, QCursor, QIcon, QTransform
from PyQt6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QPushButton,
    QStackedWidget,
    QStyle,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from sentinel.core import Database
from sentinel.core.constants import MINT
from sentinel.core.logger import ActivityLogger
from sentinel.core.models import ScanType, ThreatItem
from sentinel.core.modules import ModuleManager
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.realtime import RealTimeProtection
from sentinel.core.scanner import ScanEngine
from sentinel.core.scheduler import ScanScheduler
from sentinel.core.settings import SettingsStore
from sentinel.ui.icons import get_icon, load_app_icon
from sentinel.ui.styles import STYLESHEET

SIDEBAR_EXPANDED = 248
SIDEBAR_COLLAPSED = 76


def _load_window_icon() -> QIcon:
    return load_app_icon()


class _WindowControlBar(QFrame):
    """Subtle draggable header strip providing minimize/maximize/close without an OS titlebar."""

    def __init__(self, main_window: "MainWindow"):
        super().__init__(main_window)
        self._win = main_window
        self._drag_offset: QPoint | None = None
        self.setObjectName("windowDragBar")
        self.setFixedHeight(36)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 4, 10, 4)
        lay.setSpacing(6)
        lay.addStretch()

        self.min_btn = QPushButton("—")
        self.min_btn.setProperty("class", "winCtrlBtn")
        self.min_btn.setFixedSize(32, 26)
        self.min_btn.setToolTip("Minimize")
        self.min_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.min_btn.clicked.connect(self._win.showMinimized)

        self.max_btn = QPushButton("□")
        self.max_btn.setProperty("class", "winCtrlBtn")
        self.max_btn.setFixedSize(32, 26)
        self.max_btn.setToolTip("Maximize / Restore")
        self.max_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.max_btn.clicked.connect(self._toggle_maximize)

        self.close_btn = QPushButton("✕")
        self.close_btn.setProperty("class", "winCtrlClose")
        self.close_btn.setFixedSize(32, 26)
        self.close_btn.setToolTip("Close")
        self.close_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.close_btn.clicked.connect(self._win.close)

        lay.addWidget(self.min_btn)
        lay.addWidget(self.max_btn)
        lay.addWidget(self.close_btn)

    def _toggle_maximize(self):
        if self._win.isMaximized():
            self._win.showNormal()
            self.max_btn.setText("□")
        else:
            self._win.showMaximized()
            self.max_btn.setText("❐")

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            handle = self._win.windowHandle()
            if handle is not None and hasattr(handle, "startSystemMove"):
                if handle.startSystemMove():
                    event.accept()
                    return
            self._drag_offset = event.globalPosition().toPoint() - self._win.frameGeometry().topLeft()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if self._drag_offset is not None and (event.buttons() & Qt.MouseButton.LeftButton):
            if self._win.isMaximized():
                self._win.showNormal()
                self.max_btn.setText("□")
            self._win.move(event.globalPosition().toPoint() - self._drag_offset)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        self._drag_offset = None
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._toggle_maximize()
            event.accept()
            return
        super().mouseDoubleClickEvent(event)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Sentinel")
        # Hide native OS window titlebar without using Qt.WindowType.FramelessWindowHint
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.CustomizeWindowHint)
        win_icon = _load_window_icon()
        if not win_icon.isNull():
            self.setWindowIcon(win_icon)
        self.resize(1220, 780)
        self.setMinimumSize(980, 660)
        self.setStyleSheet(STYLESHEET)

        self.db = Database()
        self.settings = SettingsStore()
        self.logger = ActivityLogger(self.db)
        self.quarantine = QuarantineManager(self.db)
        self.modules = ModuleManager(self.settings)
        self.realtime = RealTimeProtection(self.settings, self.logger, self.quarantine)
        self.scheduler = ScanScheduler(self.settings)

        self.scan_engine: ScanEngine | None = None
        self.sidebar_collapsed = False
        self._sidebar_anim = None
        self._force_quit = False
        self._notification_target_page = "quarantine"
        self._tray_retry_timer: QTimer | None = None

        # System tray setup
        self._setup_system_tray()

        root = QWidget()
        root.setObjectName("root")
        root.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setCentralWidget(root)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self.sidebar = self._build_sidebar()
        root_layout.addWidget(self.sidebar)

        content_col = QWidget()
        content_col_lay = QVBoxLayout(content_col)
        content_col_lay.setContentsMargins(0, 0, 0, 0)
        content_col_lay.setSpacing(0)

        self.window_bar = _WindowControlBar(self)
        content_col_lay.addWidget(self.window_bar)

        self.stack = QStackedWidget()
        content_col_lay.addWidget(self.stack, 1)
        root_layout.addWidget(content_col, 1)

        self.pages = {}
        self._init_pages()

        # Connect real-time & scheduler signals
        self.realtime.threat_detected.connect(self._on_realtime_threat, Qt.ConnectionType.QueuedConnection)
        self.scheduler.scan_triggered.connect(self._on_scheduled_scan, Qt.ConnectionType.QueuedConnection)

        if self.modules.get_module_state("file_shield") and self.settings.realtime_on_startup:
            self.realtime.enable()

        self._sync_tray_protection_state()

    def _chevron_icon(self, collapsed: bool) -> QIcon:
        if not get_icon:
            return QIcon()
        base = get_icon("chevron_right", "dim", 32).pixmap(28, 28)
        if not collapsed:
            base = base.transformed(QTransform().rotate(180), Qt.TransformationMode.SmoothTransformation)
        return QIcon(base)

    def _build_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setMinimumWidth(SIDEBAR_EXPANDED)
        sidebar.setMaximumWidth(SIDEBAR_EXPANDED)
        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(16, 20, 16, 18)
        lay.setSpacing(4)
        self.sidebar_layout = lay

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(2, 0, 2, 0)
        brand_row.setSpacing(12)

        brand_badge = QFrame()
        brand_badge.setObjectName("sidebarBrandBadge")
        brand_badge.setFixedSize(42, 42)
        badge_lay = QHBoxLayout(brand_badge)
        badge_lay.setContentsMargins(0, 0, 0, 0)
        if get_icon:
            brand_icon = QLabel()
            brand_icon.setFixedSize(28, 28)
            brand_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
            brand_icon.setPixmap(get_icon("shield_check", "mint", 48).pixmap(28, 28))
        else:
            brand_icon = QLabel("🛡")
            brand_icon.setStyleSheet(f"font-size: 24px; color: {MINT}; background: transparent;")
        badge_lay.addWidget(brand_icon, 0, Qt.AlignmentFlag.AlignCenter)

        brand_text_col = QVBoxLayout()
        brand_text_col.setContentsMargins(0, 0, 0, 0)
        brand_text_col.setSpacing(1)
        brand_name = QLabel("Sentinel")
        brand_name.setObjectName("brand")
        brand_tag = QLabel("SECURITY SUITE")
        brand_tag.setObjectName("brandTag")
        brand_text_col.addWidget(brand_name)
        brand_text_col.addWidget(brand_tag)

        self.brand_icon_lbl = brand_icon
        self.brand_badge = brand_badge
        self.brand_name_lbl = brand_name
        self.brand_tag_lbl = brand_tag

        brand_row.addWidget(brand_badge)
        brand_row.addLayout(brand_text_col)
        brand_row.addStretch()
        brand_wrap = QWidget()
        brand_wrap.setLayout(brand_row)
        self.brand_wrap = brand_wrap
        lay.addWidget(brand_wrap)
        lay.addSpacing(14)

        top_div = QFrame()
        top_div.setObjectName("sidebarDivider")
        top_div.setFixedHeight(1)
        lay.addWidget(top_div)
        lay.addSpacing(10)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_group_labels: list[QLabel] = []
        self.nav_labels: dict[str, str] = {}
        self._nav_icon_names: dict[str, str] = {}

        def add_group_label(text):
            lbl = QLabel(text.upper())
            lbl.setObjectName("navGroupLabel")
            self.nav_group_labels.append(lbl)
            lay.addWidget(lbl)

        def add_nav_item(icon_name, text, checked=False, page_id=None):
            btn = QPushButton(text)
            btn.setProperty("class", "navItem")
            btn.setProperty("collapsed", False)
            btn.setCheckable(True)
            btn.setChecked(checked)
            btn.setToolTip(text)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            if get_icon and icon_name:
                btn.setIcon(get_icon(icon_name, "mint" if checked else "dim", 32))
                btn.setIconSize(QSize(28, 28))
            if page_id:
                self.nav_labels[page_id] = text
                if icon_name:
                    self._nav_icon_names[page_id] = icon_name
                btn.clicked.connect(lambda: self._navigate_to(page_id))
            self.nav_group.addButton(btn)
            lay.addWidget(btn)
            return btn

        self.nav_buttons = {}

        add_group_label("Overview")
        self.nav_buttons["status"] = add_nav_item("shield_check", "Status", checked=True, page_id="status")
        self.nav_buttons["scans"] = add_nav_item("search", "Scans", page_id="scans")
        self.nav_buttons["quarantine"] = add_nav_item("virus", "Quarantine", page_id="quarantine")
        lay.addSpacing(12)

        add_group_label("Protection")
        self.nav_buttons["firewall"] = add_nav_item("firewall", "Firewall", page_id="firewall")
        self.nav_buttons["performance"] = add_nav_item("behavior_shield", "Performance", page_id="performance")
        self.nav_buttons["privacy"] = add_nav_item("privacy_lock", "Privacy", page_id="privacy")
        self.nav_buttons["vpn"] = add_nav_item("shield_plain", "Network / VPN", page_id="vpn")
        lay.addSpacing(12)

        add_group_label("General")
        self.nav_buttons["settings"] = add_nav_item("settings_gear", "Settings", page_id="settings")

        lay.addSpacing(8)
        bottom_div = QFrame()
        bottom_div.setObjectName("sidebarDivider")
        bottom_div.setFixedHeight(1)
        lay.addWidget(bottom_div)
        lay.addSpacing(6)

        # Sidebar collapse/expand toggle button
        toggle_btn = QPushButton("Collapse")
        toggle_btn.setProperty("class", "navItem")
        toggle_btn.setProperty("collapsed", False)
        toggle_btn.setCheckable(False)
        toggle_btn.setToolTip("Collapse sidebar")
        toggle_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        if get_icon:
            toggle_btn.setIcon(self._chevron_icon(False))
            toggle_btn.setIconSize(QSize(28, 28))
        toggle_btn.clicked.connect(self._toggle_sidebar)
        self.toggle_btn = toggle_btn
        lay.addWidget(toggle_btn)
        lay.addStretch()

        oss_card = QFrame()
        oss_card.setObjectName("ossCard")
        oss_lay = QVBoxLayout(oss_card)
        oss_lay.setContentsMargins(14, 12, 14, 12)
        oss_lay.setSpacing(4)
        oss_title = QLabel("Open Source • Free")
        oss_title.setObjectName("ossTitle")
        oss_desc = QLabel("All security modules unlocked. Built for community contributors.")
        oss_desc.setObjectName("ossDesc")
        oss_desc.setWordWrap(True)
        oss_lay.addWidget(oss_title)
        oss_lay.addWidget(oss_desc)
        lay.addWidget(oss_card)
        self.oss_card = oss_card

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

        for page in self.pages.values():
            self.stack.addWidget(page)

        self._update_quarantine_badge()

    def _navigate_to(self, page_id: str):
        if page_id in self.pages:
            page = self.pages[page_id]
            self.stack.setCurrentWidget(page)
            for btn_id, btn in self.nav_buttons.items():
                is_active = btn_id == page_id
                btn.setChecked(is_active)
                if get_icon and btn_id in self._nav_icon_names:
                    btn.setIcon(
                        get_icon(
                            self._nav_icon_names[btn_id],
                            "mint" if is_active else "dim",
                            32,
                        )
                    )
            if hasattr(page, "refresh_data"):
                page.refresh_data()
            elif page_id == "quarantine" and hasattr(page, "_refresh_quarantine"):
                page._refresh_quarantine()
            elif page_id == "status" and hasattr(page, "_refresh_stats"):
                page._refresh_stats()
                page._refresh_modules()

    def _navigate_to_page(self, page_id: str):
        """Alias for navigation compatibility."""
        self._navigate_to(page_id)

    def _apply_sidebar_collapsed_visuals(self, collapsed: bool):
        for btn in list(self.nav_buttons.values()) + [self.toggle_btn]:
            btn.setProperty("collapsed", collapsed)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

        if collapsed:
            self.sidebar_layout.setContentsMargins(10, 20, 10, 16)
            for btn in self.nav_buttons.values():
                btn.setText("")
            self.toggle_btn.setText("")
            self.toggle_btn.setToolTip("Expand sidebar")
            self.toggle_btn.setIcon(self._chevron_icon(True))
            self.brand_name_lbl.hide()
            self.brand_tag_lbl.hide()
            for lbl in self.nav_group_labels:
                lbl.hide()
            self.oss_card.hide()
        else:
            self.sidebar_layout.setContentsMargins(16, 20, 16, 18)
            self.toggle_btn.setToolTip("Collapse sidebar")
            self.toggle_btn.setIcon(self._chevron_icon(False))

    def _restore_sidebar_expanded_labels(self):
        if self.sidebar_collapsed:
            return
        for page_id, btn in self.nav_buttons.items():
            if page_id == "quarantine":
                self.update_quarantine_badge()
            else:
                btn.setText(self.nav_labels.get(page_id, ""))
        self.toggle_btn.setText("Collapse")
        self.brand_name_lbl.show()
        self.brand_tag_lbl.show()
        for lbl in self.nav_group_labels:
            lbl.show()
        self.oss_card.show()

    def _toggle_sidebar(self):
        """Toggle the sidebar without a native property animation.

        Qt's width animation crashes in the supported headless CI platforms
        while the layout is processing resize events. A deterministic width
        change avoids a native Qt crash and keeps the navigation state in sync.
        """
        self.sidebar_collapsed = not self.sidebar_collapsed
        target_width = SIDEBAR_COLLAPSED if self.sidebar_collapsed else SIDEBAR_EXPANDED

        self._apply_sidebar_collapsed_visuals(self.sidebar_collapsed)
        self.sidebar.setFixedWidth(target_width)
        self._sidebar_anim = None

        if not self.sidebar_collapsed:
            self._restore_sidebar_expanded_labels()

    def update_quarantine_badge(self):
        count = self.quarantine.get_count()
        btn = self.nav_buttons.get("quarantine")
        if btn:
            text = "Quarantine"
            if count > 0:
                text += f" ({count})"
            btn.setToolTip(text)
            btn.setText(text if not self.sidebar_collapsed else "")

    def _setup_system_tray(self):
        """Setup system tray icon and menu."""
        self.tray_icon = QSystemTrayIcon(self)

        if get_icon:
            tray_pixmap = get_icon("shield_check", "mint", 64).pixmap(64, 64)
            tray_icon = QIcon(tray_pixmap)
        else:
            tray_icon = self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon)

        self.tray_icon.setIcon(tray_icon)
        tray_menu = self._build_tray_menu()
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        self.tray_icon.messageClicked.connect(self._on_tray_message_clicked)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray_icon.show()
        self.tray_icon.setToolTip("Sentinel — Protected")

    def ensure_tray_visible(self) -> bool:
        """Show the tray icon whenever the OS system tray is available."""
        if QSystemTrayIcon.isSystemTrayAvailable():
            if not self.tray_icon.isVisible():
                self.tray_icon.show()
            if hasattr(self, "protection_action"):
                self._sync_tray_protection_state()
            return self.tray_icon.isVisible()
        return False

    def start_tray_visibility_watch(self, *, max_attempts: int = 20, interval_ms: int = 1500) -> None:
        """Wait for the desktop notification area on OS login and attach the tray icon once ready."""
        if self._tray_retry_timer is not None:
            self._tray_retry_timer.stop()
            self._tray_retry_timer.deleteLater()
            self._tray_retry_timer = None

        if self.ensure_tray_visible():
            return

        attempts_left = [max(1, int(max_attempts))]
        timer = QTimer(self)
        timer.setInterval(max(50, int(interval_ms)))

        def _poll() -> None:
            if self._force_quit:
                timer.stop()
                return
            if self.ensure_tray_visible():
                timer.stop()
                return
            attempts_left[0] -= 1
            if attempts_left[0] <= 0:
                timer.stop()

        timer.timeout.connect(_poll)
        self._tray_retry_timer = timer
        timer.start()

    def _build_tray_menu(self):
        """Build system tray context menu."""
        menu = QMenu(self)

        self.show_action = QAction("Hide Sentinel", self)
        self.show_action.triggered.connect(self._toggle_window_visibility)
        menu.addAction(self.show_action)

        menu.addSeparator()

        quick_scan_action = QAction("Quick Scan", self)
        quick_scan_action.triggered.connect(self._tray_quick_scan)
        menu.addAction(quick_scan_action)

        menu.addSeparator()

        self.protection_action = QAction("Protection: ON", self)
        self.protection_action.setCheckable(True)
        self.protection_action.setChecked(True)
        self.protection_action.triggered.connect(self._toggle_protection)
        menu.addAction(self.protection_action)

        menu.addSeparator()

        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(self._quit_application)
        menu.addAction(quit_action)

        return menu

    def _sync_tray_protection_state(self):
        active_count = self.modules.get_active_count()
        total_count = self.modules.get_total_count()
        enabled = active_count > 0
        self.protection_action.blockSignals(True)
        self.protection_action.setChecked(enabled)
        self.protection_action.setText(
            f"Protection: ON ({active_count}/{total_count})" if enabled else "Protection: OFF"
        )
        self.protection_action.blockSignals(False)
        self.tray_icon.setToolTip(
            f"Sentinel — {active_count}/{total_count} modules active" if enabled else "Sentinel — Unprotected"
        )

    def _on_tray_activated(self, reason):
        """Handle tray icon activation."""
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self._toggle_window_visibility()
        elif reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self._show_window()

    def _toggle_window_visibility(self):
        if self.isVisible():
            self._hide_window()
        else:
            self._show_window()

    def _show_window(self):
        """Show, unminimize, and focus the main window."""
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, False)
        if self.isMinimized():
            self.setWindowState(
                (self.windowState() & ~Qt.WindowState.WindowMinimized)
                | Qt.WindowState.WindowActive
            )
        self.showNormal()
        self.show()
        self.activateWindow()
        self.raise_()
        self.show_action.setText("Hide Sentinel")

    def _hide_window(self):
        """Hide the main window into the system tray."""
        self.hide()
        self.show_action.setText("Show Sentinel")

    def _on_tray_message_clicked(self):
        """Open Sentinel directly to the target page (Quarantine by default) when a desktop alert is clicked."""
        target_page = (
            self._notification_target_page
            if self._notification_target_page in self.pages
            else "quarantine"
        )
        self._navigate_to(target_page)
        self.update_quarantine_badge()
        self._show_window()

    def notify_desktop(
        self,
        title: str,
        message: str,
        *,
        target_page: str = "quarantine",
        icon: QSystemTrayIcon.MessageIcon = QSystemTrayIcon.MessageIcon.Warning,
        timeout_ms: int = 5000,
    ) -> bool:
        """Display a desktop tray notification routed to a destination page when clicked."""
        self._notification_target_page = (
            target_page if target_page in self.pages else "quarantine"
        )
        if not self.settings.notifications or not QSystemTrayIcon.isSystemTrayAvailable():
            return False
        if not self.tray_icon.isVisible():
            self.tray_icon.show()
        if not self.tray_icon.isVisible():
            return False
        self.tray_icon.showMessage(title, message, icon, timeout_ms)
        return True

    def _tray_quick_scan(self):
        """Start quick scan from tray."""
        self._navigate_to("status")
        self._show_window()
        status_page = self.pages.get("status")
        if status_page and hasattr(status_page, "start_scan"):
            status_page.start_scan()

    def _toggle_protection(self, enabled: bool):
        """Toggle all protection modules and real-time monitoring."""
        for module_key, *_ in self.modules.get_module_definitions():
            self.modules.set_module_state(module_key, enabled)

        if enabled:
            self.realtime.enable()
        else:
            self.realtime.disable()

        self._sync_tray_protection_state()

        status_page = self.pages.get("status")
        if status_page:
            status_page._refresh_modules()
            status_page._update_protection_state()

        status = "enabled" if enabled else "disabled"
        self.logger.log("INFO", f"All protection modules {status} from system tray")

    def _on_realtime_threat(self, threat: ThreatItem):
        """Handle threat detected by real-time protection."""
        self.update_quarantine_badge()
        status_page = self.pages.get("status")
        if status_page:
            status_page._refresh_stats()
        quarantine_page = self.pages.get("quarantine")
        if quarantine_page:
            quarantine_page._refresh_quarantine()
        self.notify_desktop(
            "Sentinel Threat Detected",
            f"{threat.threat_type.value}: {Path(threat.path).name} ({threat.action}). Click to review Quarantine.",
            target_page="quarantine",
            icon=QSystemTrayIcon.MessageIcon.Warning,
            timeout_ms=5000,
        )

    def _on_scheduled_scan(self, scan_id: str, scan_type: ScanType, custom_path: str):
        """Handle scan triggered by ScanScheduler."""
        scans_page = self.pages.get("scans")
        if scans_page and not scans_page.scanning:
            scans_page._start_scan(scan_type, custom_path or None, low_priority=True)
            if hasattr(scans_page, "_refresh_schedules"):
                scans_page._refresh_schedules()

    def _shutdown_background_workers(self):
        """Stop timers, animations, callbacks, and background page workers before teardown."""
        from sentinel.ui.widgets.toggle_switch import ToggleSwitch

        if self._tray_retry_timer is not None:
            try:
                if self._tray_retry_timer.isActive():
                    self._tray_retry_timer.stop()
            except RuntimeError:
                pass

        for toggle in self.findChildren(ToggleSwitch):
            try:
                toggle.stop_animation()
            except RuntimeError:
                pass

        status_page = self.pages.get("status")
        if status_page is not None:
            if hasattr(status_page, "_on_log_added") and hasattr(self, "logger"):
                self.logger.remove_callback(status_page._on_log_added)
            if hasattr(status_page, "ring"):
                status_page.ring.stop_animations()

        perf_page = self.pages.get("performance")
        if perf_page is not None:
            if hasattr(perf_page, "shutdown_workers"):
                perf_page.shutdown_workers(timeout_ms=2000)
            else:
                if hasattr(perf_page, "refresh_timer") and perf_page.refresh_timer.isActive():
                    perf_page.refresh_timer.stop()
                junk_worker = getattr(perf_page, "_junk_worker", None)
                if junk_worker is not None:
                    try:
                        if junk_worker.isRunning():
                            junk_worker.wait(2000)
                    except RuntimeError:
                        pass

        privacy_page = self.pages.get("privacy")
        if privacy_page is not None:
            if hasattr(privacy_page, "shutdown_workers"):
                privacy_page.shutdown_workers(timeout_ms=2000)
            else:
                trace_worker = getattr(privacy_page, "_trace_worker", None)
                if trace_worker is not None:
                    try:
                        if trace_worker.isRunning():
                            trace_worker.wait(2000)
                    except RuntimeError:
                        pass

        for page_name in ("status", "scans"):
            page = self.pages.get(page_name)
            engine = getattr(page, "scan_engine", None) if page is not None else None
            if engine is not None:
                try:
                    if engine.isRunning():
                        engine.stop()
                        engine.wait(2000)
                except RuntimeError:
                    pass

        settings_page = self.pages.get("settings")
        if settings_page is not None:
            def_worker = getattr(settings_page, "_def_worker", None)
            if def_worker is not None:
                try:
                    def_worker.finished_update.disconnect()
                except (TypeError, RuntimeError):
                    pass
                try:
                    if def_worker.isRunning():
                        def_worker.wait(2000)
                    def_worker.deleteLater()
                except RuntimeError:
                    pass
                settings_page._def_worker = None

    def _quit_application(self):
        """Quit the application completely."""
        self._force_quit = True
        self.realtime.disable()
        if hasattr(self, "scheduler") and self.scheduler._timer.isActive():
            self.scheduler._timer.stop()
        self._shutdown_background_workers()
        self.tray_icon.hide()
        self.close()
        app = QApplication.instance()
        if app:
            app.quit()

    def closeEvent(self, event):
        """Minimize to tray on window close if enabled, unless quitting explicitly."""
        if (
            not self._force_quit
            and self.settings.minimize_to_tray
            and QSystemTrayIcon.isSystemTrayAvailable()
            and self.tray_icon.isVisible()
        ):
            self._hide_window()
            event.ignore()
        else:
            self.realtime.disable()
            if hasattr(self, "scheduler") and self.scheduler._timer.isActive():
                self.scheduler._timer.stop()
            self._shutdown_background_workers()
            event.accept()

    def _update_quarantine_badge(self):
        self.update_quarantine_badge()
