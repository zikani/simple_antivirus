"""Settings page - app configuration and preferences."""

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
    QMessageBox,
)

from sentinel.core.constants import FONT_DISPLAY, MINT, TEXT_DIM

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


class SettingsPage(QWidget):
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
        content_layout.addLayout(self._section_head("General settings", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_general_settings())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Excluded folders", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_exclusions())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Virus definitions", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_definitions())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("About", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_about())
        content_layout.addStretch()

        layout.addWidget(scroll)

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Settings")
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
        return row

    def _build_general_settings(self):
        from sentinel.ui.widgets.common import ModuleCard
        from sentinel.ui.widgets.toggle_switch import ToggleSwitch

        card = QWidget()
        card.setObjectName("statsCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(16)

        self.toggles = {}

        def add_toggle_row(label, key, description):
            row = QHBoxLayout()
            row.setContentsMargins(0, 8, 0, 8)
            
            col = QVBoxLayout()
            lbl = QLabel(label)
            lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: #E7EDF5;")
            desc = QLabel(description)
            desc.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
            desc.setWordWrap(True)
            col.addWidget(lbl)
            col.addWidget(desc)
            
            toggle = ToggleSwitch(checked=getattr(self.main_window.settings, key))
            toggle.toggled.connect(lambda c, k=key: self._on_setting_toggle(k, c))
            self.toggles[key] = toggle
            
            row.addLayout(col, 1)
            row.addWidget(toggle)
            lay.addLayout(row)

        add_toggle_row("Auto-quarantine threats", "auto_quarantine", 
                       "Automatically move detected threats to quarantine")
        add_toggle_row("Scan large files", "scan_large_files",
                       "Include files larger than 100MB in scans")
        add_toggle_row("Notifications", "notifications",
                       "Show desktop notifications for important events")

        return card

    def _build_exclusions(self):
        card = QWidget()
        card.setObjectName("statsCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        header = QHBoxLayout()
        header.addWidget(QLabel("Folders excluded from scans"))
        header.addStretch()
        add_btn = QPushButton("Add Folder")
        add_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {MINT};
                color: #062017;
                border: none;
                border-radius: 6px;
                padding: 6px 14px;
                font-weight: 700;
                font-size: 12px;
            }}
            QPushButton:hover {{
                background-color: #3EF0BE;
            }}
        """)
        add_btn.setCursor(QCursor(Qt.PointingHandCursor))
        add_btn.clicked.connect(self._add_excluded_folder)
        header.addWidget(add_btn)
        lay.addLayout(header)

        self.exclusions_list = QListWidget()
        self.exclusions_list.setAlternatingRowColors(True)
        self.exclusions_list.setStyleSheet("""
            QListWidget {
                background: transparent;
                border: none;
            }
            QListWidget::item {
                padding: 8px;
                color: #E7EDF5;
                border-radius: 4px;
            }
            QListWidget::item:hover {
                background: rgba(148,168,196,15);
            }
        """)
        lay.addWidget(self.exclusions_list)

        self._refresh_exclusions()

        return card

    def _build_definitions(self):
        card = QWidget()
        card.setObjectName("statsCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        info_row = QHBoxLayout()
        version = self.main_window.settings.last_definition_update
        if version:
            info_text = f"Last updated: {version}"
        else:
            info_text = "Definitions version: 26.7.2081 (default)"
        info_lbl = QLabel(info_text)
        info_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        info_row.addWidget(info_lbl)
        info_row.addStretch()
        lay.addLayout(info_row)

        update_btn = QPushButton("Update Definitions")
        update_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {MINT};
                color: #062017;
                border: none;
                border-radius: 6px;
                padding: 10px 20px;
                font-weight: 700;
                font-size: 13px;
            }}
            QPushButton:hover {{
                background-color: #3EF0BE;
            }}
        """)
        update_btn.setCursor(QCursor(Qt.PointingHandCursor))
        update_btn.clicked.connect(self._update_definitions)
        lay.addWidget(update_btn)

        return card

    def _build_about(self):
        card = QWidget()
        card.setObjectName("statsCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        title = QLabel("Sentinel Antivirus")
        title.setStyleSheet(f"font-family: '{FONT_DISPLAY}'; font-size: 18px; font-weight: 700; color: #E7EDF5;")
        lay.addWidget(title)

        version = QLabel("Version 1.0.0")
        version.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        lay.addWidget(version)

        lay.addSpacing(16)

        eicar_title = QLabel("EICAR Test File")
        eicar_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: #E7EDF5;")
        lay.addWidget(eicar_title)

        eicar_desc = QLabel(
            "To test Sentinel's detection capabilities, you can create an EICAR test file:\n\n"
            "1. Create a new text file\n"
            "2. Paste the following string: X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\n"
            "3. Save the file and run a scan\n\n"
            "Sentinel will detect this as a test threat (safe to use)."
        )
        eicar_desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        eicar_desc.setWordWrap(True)
        lay.addWidget(eicar_desc)

        return card

    def _on_setting_toggle(self, key, checked):
        setattr(self.main_window.settings, key, checked)

    def _add_excluded_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Exclude")
        if folder:
            self.main_window.settings.add_excluded_folder(folder)
            self._refresh_exclusions()

    def _refresh_exclusions(self):
        self.exclusions_list.clear()
        for folder in self.main_window.settings.excluded_folders:
            item = QListWidgetItem(folder)
            self.exclusions_list.addItem(item)

    def _update_definitions(self):
        from sentinel.core.signatures import SignatureDB
        db = SignatureDB()
        version = db.reload()
        self.main_window.settings.mark_definitions_updated()
        self.main_window.logger.log_definitions_updated(version)
        QMessageBox.information(self, "Definitions Updated", f"Virus definitions updated to build {version}")
