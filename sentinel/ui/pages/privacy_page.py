"""Privacy page - data protection and privacy tools."""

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


class PrivacyPage(QWidget):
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
        content_layout.addLayout(self._section_head("Privacy score", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_privacy_score())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Data tracking", "Manage"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_tracking_controls())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Browser privacy", "Configure"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_browser_privacy())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Secure cleanup", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_secure_cleanup())
        content_layout.addStretch()

        layout.addWidget(scroll)

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Privacy")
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

    def _build_privacy_score(self):
        card = QFrame()
        card.setObjectName("privacyScoreCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(16)

        header = QHBoxLayout()
        icon = QLabel("🔒")
        icon.setStyleSheet(f"font-size: 32px; background: transparent;")
        title = QLabel("Privacy Score")
        title.setObjectName("cardTitle")
        title.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};")
        
        score_badge = QLabel("78/100")
        score_badge.setObjectName("scoreBadge")
        score_badge.setStyleSheet(f"""
            background-color: {AMBER}33;
            color: {AMBER};
            border-radius: 12px;
            padding: 6px 14px;
            font-weight: 600;
            font-size: 12px;
        """)

        header.addWidget(icon)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(score_badge)

        desc = QLabel("Your privacy protection is moderate. Enable additional features to improve your score.")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        desc.setWordWrap(True)

        score_bar = QFrame()
        score_bar.setObjectName("scoreBar")
        score_bar.setFixedHeight(8)
        score_bar.setStyleSheet(f"""
            QFrame {{
                background: {TEXT_FAINT}33;
                border-radius: 4px;
            }}
        """)
        score_bar_layout = QHBoxLayout(score_bar)
        score_bar_layout.setContentsMargins(0, 0, 0, 0)
        
        score_fill = QFrame()
        score_fill.setFixedWidth(int(score_bar.width() * 0.78) if score_bar.width() > 0 else 0)
        score_fill.setStyleSheet(f"""
            QFrame {{
                background: {AMBER};
                border-radius: 4px;
            }}
        """)
        score_bar_layout.addWidget(score_fill)
        score_bar_layout.addStretch()

        recommendations = [
            "Enable browser tracking protection",
            "Clear browser cookies regularly",
            "Use secure DNS",
        ]

        rec_layout = QVBoxLayout()
        rec_layout.setSpacing(8)
        for rec in recommendations:
            rec_item = self._build_recommendation(rec)
            rec_layout.addWidget(rec_item)

        card_layout.addLayout(header)
        card_layout.addWidget(desc)
        card_layout.addSpacing(12)
        card_layout.addWidget(score_bar)
        card_layout.addSpacing(16)
        card_layout.addLayout(rec_layout)

        return card

    def _build_recommendation(self, text):
        widget = QWidget()
        item = QHBoxLayout(widget)
        item.setContentsMargins(0, 0, 0, 0)
        item.setSpacing(8)
        
        bullet = QLabel("→")
        bullet.setStyleSheet(f"color: {AMBER}; font-size: 14px;")
        
        lbl = QLabel(text)
        lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        item.addWidget(bullet)
        item.addWidget(lbl)
        item.addStretch()
        
        return widget

    def _build_tracking_controls(self):
        container = QFrame()
        container.setObjectName("trackingContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        tracking_items = [
            ("Telemetry data collection", False, "Helps improve our services"),
            ("Usage analytics", True, "Anonymous usage statistics"),
            ("Crash reports", True, "Automatic error reporting"),
            ("Location tracking", False, "For region-specific features"),
        ]

        for name, is_enabled, desc in tracking_items:
            tracking_item = self._build_tracking_item(name, is_enabled, desc)
            layout.addWidget(tracking_item)

        return container

    def _build_tracking_item(self, name, is_enabled, desc):
        item = QFrame()
        item.setObjectName("trackingItem")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        text_layout = QVBoxLayout()
        text_layout.setSpacing(4)
        name_lbl = QLabel(name)
        name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")
        desc_lbl = QLabel(desc)
        desc_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        text_layout.addWidget(name_lbl)
        text_layout.addWidget(desc_lbl)

        toggle = QPushButton("On" if is_enabled else "Off")
        toggle.setObjectName("trackingToggle")
        toggle.setCursor(QCursor(Qt.PointingHandCursor))
        toggle_color = MINT if is_enabled else TEXT_FAINT
        toggle.setStyleSheet(f"""
            QPushButton {{
                background-color: {toggle_color}22;
                color: {toggle_color};
                border: 1px solid {toggle_color};
                border-radius: 6px;
                padding: 6px 16px;
                font-size: 11px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background-color: {toggle_color}33;
            }}
        """)

        layout.addLayout(text_layout, 1)
        layout.addWidget(toggle)

        return item

    def _build_browser_privacy(self):
        container = QFrame()
        container.setObjectName("browserContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        browser_features = [
            ("Ad blocker", "Block intrusive advertisements", True),
            ("Tracker blocker", "Prevent cross-site tracking", True),
            ("Cookie manager", "Manage browser cookies", False),
            ("HTTPS everywhere", "Force secure connections", True),
            ("Fingerprint protection", "Prevent browser fingerprinting", False),
        ]

        for name, desc, is_enabled in browser_features:
            feature_item = self._build_browser_feature(name, desc, is_enabled)
            layout.addWidget(feature_item)

        return container

    def _build_browser_feature(self, name, desc, is_enabled):
        item = QFrame()
        item.setObjectName("browserFeature")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        checkbox = QLabel("☑" if is_enabled else "☐")
        checkbox.setStyleSheet(f"font-size: 16px; color: {MINT if is_enabled else TEXT_FAINT};")

        text_layout = QVBoxLayout()
        text_layout.setSpacing(4)
        name_lbl = QLabel(name)
        name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")
        desc_lbl = QLabel(desc)
        desc_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        text_layout.addWidget(name_lbl)
        text_layout.addWidget(desc_lbl)

        status = QLabel("Active" if is_enabled else "Inactive")
        status_color = MINT if is_enabled else TEXT_FAINT
        status.setStyleSheet(f"color: {status_color}; font-size: 11px; font-weight: 600;")

        layout.addWidget(checkbox)
        layout.addLayout(text_layout, 1)
        layout.addWidget(status)

        return item

    def _build_secure_cleanup(self):
        container = QFrame()
        container.setObjectName("cleanupContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        cleanup_options = [
            ("Browser history", "Chrome, Firefox, Edge", "🌐"),
            ("Download history", "Clear download records", "📥"),
            ("Form data", "Autofill and passwords", "📝"),
            ("Cookies", "All browser cookies", "🍪"),
            ("Cache", "Temporary browser files", "💾"),
        ]

        for name, desc, icon in cleanup_options:
            cleanup_item = self._build_cleanup_option(name, desc, icon)
            layout.addWidget(cleanup_item)

        clean_btn = QPushButton("Secure Cleanup")
        clean_btn.setObjectName("secureCleanBtn")
        clean_btn.setCursor(QCursor(Qt.PointingHandCursor))
        clean_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {CORAL};
                color: white;
                border: none;
                border-radius: 8px;
                padding: 12px;
                font-weight: 600;
                font-size: 14px;
            }}
            QPushButton:hover {{
                background-color: #FF6B7D;
            }}
        """)
        layout.addWidget(clean_btn)

        return container

    def _build_cleanup_option(self, name, desc, icon):
        item = QFrame()
        item.setObjectName("cleanupOption")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        icon_lbl = QLabel(icon)
        icon_lbl.setStyleSheet(f"font-size: 24px; background: transparent;")

        text_layout = QVBoxLayout()
        text_layout.setSpacing(4)
        name_lbl = QLabel(name)
        name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")
        desc_lbl = QLabel(desc)
        desc_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        text_layout.addWidget(name_lbl)
        text_layout.addWidget(desc_lbl)

        checkbox = QLabel("☐")
        checkbox.setStyleSheet(f"font-size: 16px; color: {TEXT_DIM};")

        layout.addWidget(icon_lbl)
        layout.addLayout(text_layout, 1)
        layout.addWidget(checkbox)

        return item
