"""Firewall page - network traffic monitoring and intrusion detection."""

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import (
    AMBER,
    BLUE,
    CORAL,
    FONT_DISPLAY,
    MINT,
    TEXT,
    TEXT_DIM,
    TEXT_FAINT,
)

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


class FirewallPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window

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
        content_layout.addLayout(self._section_head("Firewall status", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_status_card())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Network rules", "Manage rules"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_rules_list())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Recent activity", "View all"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_activity_log())
        content_layout.addStretch()

        layout.addWidget(scroll)

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Firewall")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()
        return row

    def _section_head(self, title, link_text):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        if link_text:
            link = QLabel(link_text)
            link.setObjectName("sectionLink")
            link.setCursor(QCursor(Qt.PointingHandCursor))
            row.addWidget(link)
        return row

    def _build_status_card(self):
        card = QFrame()
        card.setObjectName("statusCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(16)

        header = QHBoxLayout()
        icon = QLabel("🔥")
        icon.setStyleSheet(f"font-size: 32px; background: transparent;")
        title = QLabel("Firewall Protection")
        title.setObjectName("cardTitle")
        title.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};")
        
        status_indicator = QLabel("Active")
        status_indicator.setObjectName("statusBadge")
        status_indicator.setStyleSheet(f"""
            background-color: {MINT}33;
            color: {MINT};
            border-radius: 12px;
            padding: 6px 14px;
            font-weight: 600;
            font-size: 12px;
        """)

        header.addWidget(icon)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(status_indicator)

        desc = QLabel("Your firewall is actively monitoring network traffic and blocking unauthorized connections.")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        desc.setWordWrap(True)

        stats_row = QHBoxLayout()
        stats_row.setSpacing(32)
        
        blocked_stat = self._build_stat("Blocked connections", "1,247", CORAL)
        allowed_stat = self._build_stat("Allowed connections", "45,892", MINT)
        threats_stat = self._build_stat("Threats blocked", "23", AMBER)
        
        stats_row.addWidget(blocked_stat)
        stats_row.addWidget(allowed_stat)
        stats_row.addWidget(threats_stat)
        stats_row.addStretch()

        card_layout.addLayout(header)
        card_layout.addWidget(desc)
        card_layout.addSpacing(16)
        card_layout.addLayout(stats_row)

        return card

    def _build_stat(self, label, value, color):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        
        val_lbl = QLabel(value)
        val_lbl.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};")
        
        lbl_lbl = QLabel(label)
        lbl_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        layout.addWidget(val_lbl)
        layout.addWidget(lbl_lbl)
        return widget

    def _build_rules_list(self):
        container = QFrame()
        container.setObjectName("rulesContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(8)

        rules = [
            ("Block incoming connections on port 22", True, "SSH"),
            ("Allow HTTP/HTTPS traffic", True, "Web"),
            ("Block P2P file sharing", False, "P2P"),
            ("Allow local network traffic", True, "LAN"),
        ]

        for rule_text, is_active, tag in rules:
            rule_item = self._build_rule_item(rule_text, is_active, tag)
            layout.addWidget(rule_item)

        add_btn = QPushButton("+ Add new rule")
        add_btn.setObjectName("addRuleBtn")
        add_btn.setCursor(QCursor(Qt.PointingHandCursor))
        add_btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: {MINT};
                border: 1px dashed {MINT};
                border-radius: 8px;
                padding: 12px;
                font-weight: 600;
                font-size: 13px;
            }}
            QPushButton:hover {{
                background: {MINT}11;
            }}
        """)
        layout.addWidget(add_btn)

        return container

    def _build_rule_item(self, text, is_active, tag):
        item = QFrame()
        item.setObjectName("ruleItem")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        status_dot = QLabel("●")
        status_color = MINT if is_active else TEXT_FAINT
        status_dot.setStyleSheet(f"color: {status_color}; font-size: 12px;")

        text_lbl = QLabel(text)
        text_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px;")
        text_lbl.setWordWrap(True)

        tag_lbl = QLabel(tag)
        tag_lbl.setObjectName("ruleTag")
        tag_lbl.setStyleSheet(f"""
            background: {BLUE}22;
            color: {BLUE};
            border-radius: 6px;
            padding: 4px 10px;
            font-size: 11px;
            font-weight: 600;
        """)

        layout.addWidget(status_dot)
        layout.addWidget(text_lbl, 1)
        layout.addWidget(tag_lbl)

        return item

    def _build_activity_log(self):
        container = QFrame()
        container.setObjectName("activityContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(0)

        activities = [
            ("Blocked connection from 192.168.1.45", "2 minutes ago", CORAL),
            ("Allowed outbound connection to api.example.com", "5 minutes ago", MINT),
            ("Blocked suspicious port scan", "12 minutes ago", AMBER),
            ("Allowed local network discovery", "1 hour ago", MINT),
        ]

        for i, (activity, time, color) in enumerate(activities):
            activity_item = self._build_activity_item(activity, time, color)
            layout.addWidget(activity_item)
            if i < len(activities) - 1:
                line = QLabel()
                line.setFixedHeight(1)
                line.setStyleSheet(f"background: {TEXT_FAINT}33;")
                layout.addWidget(line)

        return container

    def _build_activity_item(self, activity, time, color):
        item = QWidget()
        layout = QHBoxLayout(item)
        layout.setContentsMargins(0, 12, 0, 12)
        layout.setSpacing(12)

        icon = QLabel("●")
        icon.setStyleSheet(f"color: {color}; font-size: 8px;")

        activity_lbl = QLabel(activity)
        activity_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px;")
        activity_lbl.setWordWrap(True)

        time_lbl = QLabel(time)
        time_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")

        layout.addWidget(icon)
        layout.addWidget(activity_lbl, 1)
        layout.addWidget(time_lbl)

        return item
