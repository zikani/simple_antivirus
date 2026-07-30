"""Performance page - system optimization and junk file cleanup."""

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QProgressBar,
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


class PerformancePage(QWidget):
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
        content_layout.addLayout(self._section_head("System health", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_health_card())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Junk files", "Scan now"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_junk_files())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Startup programs", "Manage"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_startup_programs())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("System optimization", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_optimization_tools())
        content_layout.addStretch()

        layout.addWidget(scroll)

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Performance")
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

    def _build_health_card(self):
        card = QFrame()
        card.setObjectName("healthCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(16)

        header = QHBoxLayout()
        icon = QLabel("⚡")
        icon.setStyleSheet(f"font-size: 32px; background: transparent;")
        title = QLabel("System Health")
        title.setObjectName("cardTitle")
        title.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};")
        
        health_score = QLabel("Good")
        health_score.setObjectName("healthBadge")
        health_score.setStyleSheet(f"""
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
        header.addWidget(health_score)

        desc = QLabel("Your system is running optimally. No critical issues detected.")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        desc.setWordWrap(True)

        stats_row = QHBoxLayout()
        stats_row.setSpacing(32)
        
        cpu_stat = self._build_stat("CPU usage", "23%", MINT)
        memory_stat = self._build_stat("Memory usage", "4.2 GB / 16 GB", MINT)
        disk_stat = self._build_stat("Disk usage", "67%", AMBER)
        
        stats_row.addWidget(cpu_stat)
        stats_row.addWidget(memory_stat)
        stats_row.addWidget(disk_stat)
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

    def _build_junk_files(self):
        container = QFrame()
        container.setObjectName("junkContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(16)

        header = QHBoxLayout()
        icon = QLabel("🗑️")
        icon.setStyleSheet(f"font-size: 24px; background: transparent;")
        
        title_layout = QVBoxLayout()
        title = QLabel("Junk Files")
        title.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 600; font-size: 15px; color: {TEXT};")
        desc = QLabel("2.3 GB of temporary files and cache can be cleaned")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        title_layout.addWidget(title)
        title_layout.addWidget(desc)
        
        scan_btn = QPushButton("Scan")
        scan_btn.setObjectName("junkScanBtn")
        scan_btn.setCursor(QCursor(Qt.PointingHandCursor))
        scan_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {MINT};
                color: #062017;
                border: none;
                border-radius: 8px;
                padding: 10px 20px;
                font-weight: 600;
                font-size: 13px;
            }}
            QPushButton:hover {{
                background-color: #3EF0BE;
            }}
        """)

        header.addWidget(icon)
        header.addLayout(title_layout)
        header.addStretch()
        header.addWidget(scan_btn)

        junk_categories = [
            ("Temporary files", "856 MB"),
            ("Browser cache", "642 MB"),
            ("Application cache", "412 MB"),
            ("System logs", "234 MB"),
            ("Recycle bin", "156 MB"),
        ]

        for category, size in junk_categories:
            cat_item = self._build_junk_category(category, size)
            layout.addWidget(cat_item)

        clean_btn = QPushButton("Clean All (2.3 GB)")
        clean_btn.setObjectName("cleanAllBtn")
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

        layout.addLayout(header)
        return container

    def _build_junk_category(self, category, size):
        item = QFrame()
        item.setObjectName("junkCategory")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(12)

        checkbox = QLabel("☐")
        checkbox.setStyleSheet(f"font-size: 16px; color: {TEXT_DIM};")

        cat_lbl = QLabel(category)
        cat_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px;")

        size_lbl = QLabel(size)
        size_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")

        layout.addWidget(checkbox)
        layout.addWidget(cat_lbl, 1)
        layout.addWidget(size_lbl)

        return item

    def _build_startup_programs(self):
        container = QFrame()
        container.setObjectName("startupContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(8)

        programs = [
            ("Slack", "Enabled", "12s impact"),
            ("Spotify", "Enabled", "8s impact"),
            ("Discord", "Disabled", "15s impact"),
            ("OneDrive", "Enabled", "5s impact"),
        ]

        for name, status, impact in programs:
            prog_item = self._build_startup_item(name, status, impact)
            layout.addWidget(prog_item)

        return container

    def _build_startup_item(self, name, status, impact):
        item = QFrame()
        item.setObjectName("startupItem")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        name_lbl = QLabel(name)
        name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")

        status_lbl = QLabel(status)
        status_color = MINT if status == "Enabled" else TEXT_FAINT
        status_lbl.setStyleSheet(f"color: {status_color}; font-size: 12px;")

        impact_lbl = QLabel(impact)
        impact_color = CORAL if "15s" in impact else MINT
        impact_lbl.setStyleSheet(f"color: {impact_color}; font-size: 11px;")

        toggle = QPushButton("Toggle")
        toggle.setObjectName("startupToggle")
        toggle.setCursor(QCursor(Qt.PointingHandCursor))
        toggle.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: {BLUE};
                border: 1px solid {BLUE};
                border-radius: 6px;
                padding: 6px 12px;
                font-size: 11px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background: {BLUE}11;
            }}
        """)

        layout.addWidget(name_lbl, 1)
        layout.addWidget(status_lbl)
        layout.addWidget(impact_lbl)
        layout.addWidget(toggle)

        return item

    def _build_optimization_tools(self):
        container = QFrame()
        container.setObjectName("toolsContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        tools = [
            ("Disk Defragmenter", "Optimize disk performance", "💾"),
            ("Registry Cleaner", "Fix registry errors", "🔧"),
            ("Memory Optimizer", "Free up RAM", "🧠"),
            ("Service Manager", "Manage system services", "⚙️"),
        ]

        for name, desc, icon in tools:
            tool_item = self._build_tool_item(name, desc, icon)
            layout.addWidget(tool_item)

        return container

    def _build_tool_item(self, name, desc, icon):
        item = QFrame()
        item.setObjectName("toolItem")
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

        run_btn = QPushButton("Run")
        run_btn.setObjectName("toolRunBtn")
        run_btn.setCursor(QCursor(Qt.PointingHandCursor))
        run_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {MINT};
                color: #062017;
                border: none;
                border-radius: 6px;
                padding: 8px 16px;
                font-weight: 600;
                font-size: 12px;
            }}
            QPushButton:hover {{
                background-color: #3EF0BE;
            }}
        """)

        layout.addWidget(icon_lbl)
        layout.addLayout(text_layout, 1)
        layout.addWidget(run_btn)

        return item
