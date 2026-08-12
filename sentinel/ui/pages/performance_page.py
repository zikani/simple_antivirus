"""Performance page - system optimization and junk file cleanup."""

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QProgressBar,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.performance import PerformanceMonitor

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
        self.performance_monitor = PerformanceMonitor()
        self.junk_categories = []
        self.selected_categories = set()
        self.startup_programs = []
        
        # Timer for refreshing system health
        self.refresh_timer = QTimer()
        self.refresh_timer.timeout.connect(self._refresh_system_health)
        self.refresh_timer.start(5000)  # Refresh every 5 seconds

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
        content_layout.addLayout(self._section_head("System health", "Refresh"))
        content_layout.addSpacing(12)
        self.health_card = self._build_health_card()
        content_layout.addWidget(self.health_card)
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Junk files", "Scan now"))
        content_layout.addSpacing(12)
        self.junk_container = self._build_junk_files()
        content_layout.addWidget(self.junk_container)
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Startup programs", "Refresh"))
        content_layout.addSpacing(12)
        self.startup_container = self._build_startup_programs_container()
        content_layout.addWidget(self.startup_container)
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("System optimization", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_optimization_tools())
        content_layout.addStretch()

        layout.addWidget(scroll)
        
        # Initial data load
        self._load_initial_data()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Performance")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()
        return row

    def _load_initial_data(self):
        """Load initial data when page is created."""
        self._refresh_system_health()
        self._load_startup_programs()
    
    def _refresh_system_health(self):
        """Refresh system health metrics."""
        health = self.performance_monitor.get_system_health()
        self._update_health_card(health)
        
        # Save to database
        self.main_window.db.add_performance_record(
            health.cpu_percent,
            health.memory_percent,
            health.disk_percent,
            health.health_status
        )
    
    def _update_health_card(self, health):
        """Update health card with current metrics."""
        # Update health score badge
        health_badge = self.health_card.findChild(QLabel, "healthBadge")
        if health_badge:
            health_badge.setText(health.health_status)
            # Update color based on status
            if health.health_status == "Good":
                health_badge.setStyleSheet(f"""
                    background-color: {MINT}33;
                    color: {MINT};
                    border-radius: 12px;
                    padding: 6px 14px;
                    font-weight: 600;
                    font-size: 12px;
                """)
            elif health.health_status == "Fair":
                health_badge.setStyleSheet(f"""
                    background-color: {AMBER}33;
                    color: {AMBER};
                    border-radius: 12px;
                    padding: 6px 14px;
                    font-weight: 600;
                    font-size: 12px;
                """)
            else:
                health_badge.setStyleSheet(f"""
                    background-color: {CORAL}33;
                    color: {CORAL};
                    border-radius: 12px;
                    padding: 6px 14px;
                    font-weight: 600;
                    font-size: 12px;
                """)
        
        # Update description
        desc = self.health_card.findChild(QLabel, "healthDesc")
        if desc:
            if health.health_status == "Good":
                desc.setText("Your system is running optimally. No critical issues detected.")
            elif health.health_status == "Fair":
                desc.setText("Your system has some performance issues. Consider optimization.")
            else:
                desc.setText("Your system has critical performance issues. Immediate action recommended.")
        
        # Update stats
        cpu_stat = self.health_card.findChild(QWidget, "cpuStat")
        if cpu_stat:
            val_lbl = cpu_stat.findChild(QLabel)
            if val_lbl:
                color = CORAL if health.cpu_percent > 80 else (AMBER if health.cpu_percent > 60 else MINT)
                val_lbl.setText(f"{health.cpu_percent:.0f}%")
                val_lbl.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};")
        
        memory_stat = self.health_card.findChild(QWidget, "memoryStat")
        if memory_stat:
            val_lbl = memory_stat.findChild(QLabel)
            if val_lbl:
                color = CORAL if health.memory_percent > 85 else (AMBER if health.memory_percent > 70 else MINT)
                val_lbl.setText(f"{health.memory_used_gb:.1f} GB / {health.memory_total_gb:.0f} GB")
                val_lbl.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};")
        
        disk_stat = self.health_card.findChild(QWidget, "diskStat")
        if disk_stat:
            val_lbl = disk_stat.findChild(QLabel)
            if val_lbl:
                color = CORAL if health.disk_percent > 90 else (AMBER if health.disk_percent > 75 else MINT)
                val_lbl.setText(f"{health.disk_percent:.0f}%")
                val_lbl.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};")
    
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
            if title == "Junk files" and link_text == "Scan now":
                link.mousePressEvent = lambda e: self._scan_junk_files()
            elif title == "Startup programs" and link_text == "Refresh":
                link.mousePressEvent = lambda e: self._load_startup_programs()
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
        desc.setObjectName("healthDesc")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        desc.setWordWrap(True)

        stats_row = QHBoxLayout()
        stats_row.setSpacing(32)
        
        cpu_stat = self._build_stat("CPU usage", "0%", MINT, "cpuStat")
        memory_stat = self._build_stat("Memory usage", "0 GB / 0 GB", MINT, "memoryStat")
        disk_stat = self._build_stat("Disk usage", "0%", AMBER, "diskStat")
        
        stats_row.addWidget(cpu_stat)
        stats_row.addWidget(memory_stat)
        stats_row.addWidget(disk_stat)
        stats_row.addStretch()

        card_layout.addLayout(header)
        card_layout.addWidget(desc)
        card_layout.addSpacing(16)
        card_layout.addLayout(stats_row)

        return card

    def _build_stat(self, label, value, color, object_name=None):
        widget = QWidget()
        if object_name:
            widget.setObjectName(object_name)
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
        desc.setObjectName("junkDesc")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        title_layout.addWidget(title)
        title_layout.addWidget(desc)
        
        scan_btn = QPushButton("Scan")
        scan_btn.setObjectName("junkScanBtn")
        scan_btn.setCursor(QCursor(Qt.PointingHandCursor))
        scan_btn.clicked.connect(self._scan_junk_files)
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

        self.junk_categories_layout = QVBoxLayout()
        self.junk_categories_layout.setSpacing(8)
        layout.addLayout(self.junk_categories_layout)

        self.clean_btn = QPushButton("Clean All (0 B)")
        self.clean_btn.setObjectName("cleanAllBtn")
        self.clean_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.clean_btn.clicked.connect(self._clean_selected_junk)
        self.clean_btn.setEnabled(False)
        self.clean_btn.setStyleSheet(f"""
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
            QPushButton:disabled {{
                background-color: {TEXT_FAINT};
                color: {TEXT_DIM};
            }}
        """)
        layout.addWidget(self.clean_btn)

        layout.addLayout(header)
        return container

    def _scan_junk_files(self):
        """Scan for junk files."""
        # Clear existing categories
        for i in reversed(range(self.junk_categories_layout.count())):
            self.junk_categories_layout.itemAt(i).widget().setParent(None)
        
        self.selected_categories.clear()
        self.junk_categories = self.performance_monitor.scan_junk_files()
        
        total_size = 0
        for category in self.junk_categories:
            total_size += category.size_bytes
            cat_item = self._build_junk_category(category)
            self.junk_categories_layout.addWidget(cat_item)
        
        # Update clean button
        self._update_clean_button(total_size)
        
        # Update description
        desc = self.junk_container.findChild(QLabel, "junkDesc")
        if desc:
            if total_size > 0:
                desc.setText(f"{self.performance_monitor.format_size(total_size)} of temporary files and cache can be cleaned")
            else:
                desc.setText("No junk files found")
    
    def _update_clean_button(self, total_size):
        """Update clean button text and state."""
        if total_size > 0:
            self.clean_btn.setText(f"Clean All ({self.performance_monitor.format_size(total_size)})")
            self.clean_btn.setEnabled(True)
        else:
            self.clean_btn.setText("Clean All (0 B)")
            self.clean_btn.setEnabled(False)
    
    def _build_junk_category(self, category):
        item = QFrame()
        item.setObjectName("junkCategory")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(12)

        checkbox = QCheckBox()
        checkbox.setChecked(True)
        checkbox.stateChanged.connect(lambda state, cat=category: self._on_category_selected(cat, state))
        checkbox.setStyleSheet(f"""
            QCheckBox {{
                color: {TEXT_DIM};
                spacing: 8px;
            }}
            QCheckBox::indicator {{
                width: 18px;
                height: 18px;
                border: 2px solid {TEXT_DIM};
                border-radius: 4px;
                background: transparent;
            }}
            QCheckBox::indicator:checked {{
                background-color: {MINT};
                border-color: {MINT};
            }}
        """)

        cat_lbl = QLabel(category.name)
        cat_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px;")

        size_lbl = QLabel(self.performance_monitor.format_size(category.size_bytes))
        size_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")

        layout.addWidget(checkbox)
        layout.addWidget(cat_lbl, 1)
        layout.addWidget(size_lbl)

        return item
    
    def _on_category_selected(self, category, state):
        """Handle category selection change."""
        if state == 2:  # Checked
            self.selected_categories.add(category.name)
        else:  # Unchecked
            self.selected_categories.discard(category.name)
        
        # Calculate selected size
        selected_size = sum(
            cat.size_bytes for cat in self.junk_categories 
            if cat.name in self.selected_categories
        )
        self._update_clean_button(selected_size)
    
    def _clean_selected_junk(self):
        """Clean selected junk files."""
        categories_to_clean = [
            cat for cat in self.junk_categories 
            if cat.name in self.selected_categories
        ]
        
        if categories_to_clean:
            cleaned = self.performance_monitor.clean_junk_files(categories_to_clean)
            # Refresh scan
            self._scan_junk_files()

    def _build_startup_programs_container(self):
        """Build the startup programs container."""
        container = QFrame()
        container.setObjectName("startupContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(8)
        return container
    
    def _load_startup_programs(self):
        """Load startup programs."""
        # Clear existing programs
        layout = self.startup_container.layout()
        for i in reversed(range(layout.count())):
            layout.itemAt(i).widget().setParent(None)
        
        self.startup_programs = self.performance_monitor.get_startup_programs()
        
        for program in self.startup_programs:
            prog_item = self._build_startup_item(program)
            layout.addWidget(prog_item)

    def _build_startup_item(self, program):
        item = QFrame()
        item.setObjectName("startupItem")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        name_lbl = QLabel(program.name)
        name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")

        status_lbl = QLabel("Enabled" if program.enabled else "Disabled")
        status_color = MINT if program.enabled else TEXT_FAINT
        status_lbl.setStyleSheet(f"color: {status_color}; font-size: 12px;")

        impact_text = f"{program.impact.capitalize()} impact"
        impact_lbl = QLabel(impact_text)
        impact_color = CORAL if program.impact == "high" else (AMBER if program.impact == "medium" else MINT)
        impact_lbl.setStyleSheet(f"color: {impact_color}; font-size: 11px;")

        toggle = QPushButton("Disable" if program.enabled else "Enable")
        toggle.setObjectName("startupToggle")
        toggle.setCursor(QCursor(Qt.PointingHandCursor))
        toggle.clicked.connect(lambda checked, prog=program: self._toggle_startup_program(prog))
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
    
    def _toggle_startup_program(self, program):
        """Toggle a startup program."""
        new_state = not program.enabled
        success = self.performance_monitor.toggle_startup_program(program.name, new_state)
        
        if success:
            program.enabled = new_state
            self._load_startup_programs()  # Refresh list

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
