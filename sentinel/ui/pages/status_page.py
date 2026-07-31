"""Status page - main dashboard with scan controls and activity log."""

from datetime import datetime
from PyQt5.QtCore import Qt, QTimer, QSize
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sentinel.core import ScanEngine, ScanType, ThreatItem
from sentinel.core.constants import (
    AMBER,
    AMBER_DIM,
    BLUE,
    BLUE_DIM,
    CORAL,
    CORAL_DIM,
    FONT_DISPLAY,
    FONT_MONO,
    LINE,
    MINT,
    MINT_DIM,
    TEXT,
    TEXT_DIM,
    TEXT_FAINT,
)
from sentinel.core.models import LogEntry
from sentinel.ui.widgets.common import ModuleCard, QuickCard, hline
from sentinel.ui.widgets.status_ring import StatusRing

# Import icon loader
import sys
from pathlib import Path
ASSETS_DIR = Path(__file__).parent.parent.parent.parent / "assets"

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


class StatusPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.scanning = False
        self.scan_engine = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        scroll.setWidget(content)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(34, 22, 34, 40)
        content_layout.setSpacing(0)

        content_layout.addLayout(self._build_topbar())
        content_layout.addSpacing(22)
        content_layout.addWidget(self._build_hero())
        content_layout.addSpacing(20)
        content_layout.addLayout(self._build_quick_row())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Protection modules", "Manage all"))
        content_layout.addSpacing(12)
        content_layout.addLayout(self._build_modules_grid())
        content_layout.addSpacing(22)
        content_layout.addLayout(self._build_lower_grid())
        content_layout.addStretch()

        layout.addWidget(scroll)

        self._refresh_modules()
        self._refresh_stats()
        self._refresh_log()
        
        self.main_window.logger.add_callback(self._on_log_added)

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Status")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()

        bell = QPushButton()
        bell.setProperty("class", "iconBtn")
        bell.setFixedSize(40, 40)
        bell.setCursor(QCursor(Qt.PointingHandCursor))
        if get_icon:
            bell.setIcon(get_icon("bell", "dim", 24))
            bell.setIconSize(QSize(24, 24))

        help_btn = QPushButton()
        help_btn.setProperty("class", "iconBtn")
        help_btn.setFixedSize(40, 40)
        help_btn.setCursor(QCursor(Qt.PointingHandCursor))
        if get_icon:
            help_btn.setIcon(get_icon("help_circle", "dim", 24))
            help_btn.setIconSize(QSize(24, 24))

        avatar = QLabel("JM")
        avatar.setObjectName("avatar")
        avatar.setFixedSize(36, 36)
        avatar.setAlignment(Qt.AlignCenter)

        row.addWidget(bell)
        row.addWidget(help_btn)
        row.addWidget(avatar)
        return row

    def _build_hero(self):
        card = QWidget()
        card.setObjectName("heroCard")
        outer = QHBoxLayout(card)
        outer.setContentsMargins(40, 34, 40, 34)
        outer.setSpacing(36)

        self.ring = StatusRing()
        outer.addWidget(self.ring)

        mid = QVBoxLayout()
        mid.setSpacing(6)
        eyebrow = QLabel("●  REAL-TIME SHIELD ACTIVE")
        eyebrow.setObjectName("heroEyebrow")
        title = QLabel("Your device is secure")
        title.setObjectName("heroTitle")
        desc = QLabel(
            "All protection modules are running. Sentinel is watching files, web\n"
            "traffic, and email in the background — no action needed right now."
        )
        desc.setObjectName("heroDesc")
        mid.addWidget(eyebrow)
        mid.addWidget(title)
        mid.addSpacing(4)
        mid.addWidget(desc)
        mid.addSpacing(14)

        meta_row = QHBoxLayout()
        meta_row.setSpacing(28)
        self.last_scan_lbl = self._meta_block("LAST SCAN", "Never")
        meta_row.addLayout(self.last_scan_lbl[0])
        meta_row.addLayout(self._meta_block("FILES CHECKED", "0")[0])
        meta_row.addLayout(self._meta_block("DEFINITIONS", self.main_window.db.get_stat("threats_blocked"))[0])
        meta_row.addStretch()
        mid.addLayout(meta_row)
        mid.addStretch()
        outer.addLayout(mid, 1)

        actions = QVBoxLayout()
        actions.setSpacing(10)
        self.scan_btn = QPushButton("Run Smart Scan")
        self.scan_btn.setObjectName("scanBtn")
        self.scan_btn.setCursor(QCursor(Qt.PointingHandCursor))
        if get_icon:
            self.scan_btn.setIcon(get_icon("search", "text", 20))
            self.scan_btn.setIconSize(QSize(20, 20))
        self.scan_btn.clicked.connect(self.start_scan)

        schedule_btn = QPushButton("Schedule scan")
        schedule_btn.setObjectName("scheduleBtn")
        schedule_btn.setCursor(QCursor(Qt.PointingHandCursor))

        actions.addWidget(self.scan_btn)
        actions.addWidget(schedule_btn)

        self.progress_wrap = QWidget()
        pw_lay = QVBoxLayout(self.progress_wrap)
        pw_lay.setContentsMargins(0, 6, 0, 0)
        pw_lay.setSpacing(6)
        prow = QHBoxLayout()
        self.scan_file_lbl = QLabel("Preparing…")
        self.scan_file_lbl.setObjectName("scanFileLbl")
        self.scan_pct_lbl = QLabel("0%")
        self.scan_pct_lbl.setObjectName("scanPctLbl")
        prow.addWidget(self.scan_file_lbl)
        prow.addStretch()
        prow.addWidget(self.scan_pct_lbl)
        pw_lay.addLayout(prow)
        self.scan_bar = QProgressBar()
        self.scan_bar.setObjectName("scanBar")
        self.scan_bar.setTextVisible(False)
        self.scan_bar.setFixedHeight(5)
        self.scan_bar.setRange(0, 100)
        pw_lay.addWidget(self.scan_bar)
        self.progress_wrap.hide()

        actions.addWidget(self.progress_wrap)
        actions.addStretch()
        outer.addLayout(actions)

        return card

    def _meta_block(self, label, value):
        lay = QVBoxLayout()
        lay.setSpacing(2)
        lbl = QLabel(label)
        lbl.setProperty("class", "metaLabel")
        val = QLabel(str(value))
        val.setProperty("class", "metaValue")
        lay.addWidget(lbl)
        lay.addWidget(val)
        return lay, val

    def _build_quick_row(self):
        row = QHBoxLayout()
        row.setSpacing(14)
        row.addWidget(QuickCard("wifi", "rgba(76,141,255,34)", BLUE, "Wi-Fi Inspector",
                                 "Check your network for open ports and weak passwords."))
        row.addWidget(QuickCard("refresh_sync", MINT_DIM, MINT, "Software Updater",
                                 "3 apps have security patches waiting to install."))
        row.addWidget(QuickCard("behavior_shield", "rgba(255,178,56,34)", AMBER, "Performance",
                                 "Clear junk files and speed up startup."))
        row.addWidget(QuickCard("virus", "rgba(255,82,102,34)", CORAL, "Quarantine",
                                 f"{self.main_window.quarantine.get_count()} items isolated and waiting for review."))
        return row

    def _section_head(self, title, link_text):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        link = QLabel(link_text)
        link.setObjectName("sectionLink")
        row.addWidget(lbl)
        row.addStretch()
        row.addWidget(link)
        return row

    def _build_modules_grid(self):
        grid = QGridLayout()
        grid.setSpacing(14)
        self.module_cards = {}
        
        icon_mapping = {
            "file_shield": "file_shield",
            "web_shield": "web_shield",
            "email_guard": "email_guard",
            "firewall": "firewall",
            "ransomware_shield": "shield_alert",
            "behavior_shield": "behavior_shield",
        }
        for key, name, desc, default, premium in self.main_window.modules.get_module_definitions():
            checked = self.main_window.modules.get_module_state(key)
            icon_name = icon_mapping.get(key, "shield_check")
            card = ModuleCard(
                icon_name, name, desc, checked=checked, premium=premium,
                on_toggle=lambda c, k=key: self._on_module_toggle(k, c)
            )
            self.module_cards[key] = card
            idx = list(self.main_window.modules.get_module_definitions()).index((key, name, desc, default, premium))
            grid.addWidget(card, idx // 3, idx % 3)
        return grid

    def _build_lower_grid(self):
        row = QHBoxLayout()
        row.setSpacing(16)

        stats = QWidget()
        stats.setObjectName("statsCard")
        s_lay = QVBoxLayout(stats)
        s_lay.setContentsMargins(20, 20, 20, 20)
        s_lay.setSpacing(4)
        head = QLabel("This month")
        head.setObjectName("sectionHead")
        s_lay.addWidget(head)
        s_lay.addSpacing(10)

        self.stat_items = []
        stat_configs = [
            ("Threats blocked", "threats_blocked", CORAL),
            ("Sites blocked", "sites_blocked", MINT),
            ("Scans completed", "scans_completed", TEXT),
            ("Files checked", "files_checked", TEXT),
            ("Avg. scan time", "avg_scan_time", TEXT),
        ]
        for idx, (label, key, color) in enumerate(stat_configs):
            if idx > 0:
                s_lay.addWidget(hline())
            srow = QHBoxLayout()
            srow.setContentsMargins(0, 8, 0, 8)
            l = QLabel(label)
            l.setProperty("class", "statLabel")
            v = QLabel("0")
            v.setStyleSheet(f"font-family: '{FONT_MONO}'; font-size: 15px; font-weight: 600; color: {color};")
            srow.addWidget(l)
            srow.addStretch()
            srow.addWidget(v)
            s_lay.addLayout(srow)
            self.stat_items.append((key, v))

        logc = QWidget()
        logc.setObjectName("logCard")
        l_lay = QVBoxLayout(logc)
        l_lay.setContentsMargins(20, 20, 20, 12)
        l_lay.setSpacing(10)
        log_head = QLabel("Activity log")
        log_head.setObjectName("sectionHead")
        l_lay.addWidget(log_head)

        self.log_list = QListWidget()
        self.log_list.setObjectName("logList")
        self.log_list.setFrameShape(QFrame.NoFrame)
        self.log_list.setMaximumHeight(230)
        self.log_list.setFocusPolicy(Qt.NoFocus)
        l_lay.addWidget(self.log_list)

        row.addWidget(stats, 10)
        row.addWidget(logc, 13)
        return row

    def _on_module_toggle(self, key, checked):
        self.main_window.modules.set_module_state(key, checked)
        self.main_window.logger.log_module_toggled(
            self.main_window.modules.get_module_display_name(key), checked
        )

    def _refresh_modules(self):
        for key, card in self.module_cards.items():
            checked = self.main_window.modules.get_module_state(key)
            card.set_checked(checked)

    def _refresh_stats(self):
        stats = self.main_window.db.get_monthly_stats()
        for key, label in self.stat_items:
            if key in stats:
                label.setText(str(stats[key]))

        last_scan = self.main_window.db.get_last_scan_display()
        self.last_scan_lbl[1].setText(last_scan)

    def _refresh_log(self):
        self.log_list.clear()
        logs = self.main_window.logger.get_recent_logs(50)
        for log in logs:
            self._add_log_row(log)

    def _add_log_row(self, log: LogEntry, top=False):
        from sentinel.ui.widgets.common import LogRow
        item = QListWidgetItem()
        widget = LogRow(log.time_str, log.tag, log.message)
        item.setSizeHint(widget.sizeHint())
        if top:
            self.log_list.insertItem(0, item)
        else:
            self.log_list.addItem(item)
        self.log_list.setItemWidget(item, widget)

    def _on_log_added(self, log: LogEntry):
        self._add_log_row(log, top=True)

    def start_scan(self):
        if self.scanning:
            return
        
        self.scanning = True
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Scanning…")
        self.progress_wrap.show()
        self.scan_bar.setValue(0)
        self.ring.set_color(BLUE)
        self.ring.start_sweep()
        self.ring.status_lbl.setText("Scanning")
        self.ring.sub_lbl.setText("Checking files…")
        
        self.main_window.logger.log_scan_started("quick")
        
        self.scan_engine = ScanEngine(
            ScanType.QUICK,
            settings=self.main_window.settings,
            logger=self.main_window.logger,
            quarantine=self.main_window.quarantine,
        )
        self.scan_engine.progress.connect(self._on_scan_progress)
        self.scan_engine.threat_found.connect(self._on_threat_found)
        self.scan_engine.finished.connect(self._on_scan_finished)
        self.scan_engine.start()

    def _on_scan_progress(self, pct, current_file):
        self.scan_bar.setValue(pct)
        self.scan_pct_lbl.setText(f"{pct}%")
        self.scan_file_lbl.setText(current_file)
        self.ring.set_progress(pct)

    def _on_threat_found(self, threat: ThreatItem):
        self.main_window.logger.log_threat_found(threat.path, threat.threat_type.value)

    def _on_scan_finished(self, report):
        self.scanning = False
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("🔍  Run Smart Scan")
        self.ring.stop_sweep()
        self.ring.set_color(MINT)
        self.progress_wrap.hide()
        
        self.main_window.logger.log_scan_completed(
            report.scan_type.value, report.files_checked, report.threats_found
        )
        self.main_window.db.add_scan_history(
            report.scan_type.value,
            report.files_checked,
            report.threats_found,
            report.duration_seconds,
            report.started_at,
            report.finished_at,
        )
        self.main_window.db.increment_stat("files_checked_total", report.files_checked)
        
        self._refresh_stats()
        self.main_window.update_quarantine_badge()
