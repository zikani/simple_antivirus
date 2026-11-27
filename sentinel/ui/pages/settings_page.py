"""Settings page - app configuration, exclusions, and virus definitions."""

from __future__ import annotations

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import CORAL, EICAR_STRING, FONT_DISPLAY, MINT, TEXT, TEXT_DIM
from sentinel.core.signature_db import SignatureDatabase
from sentinel.ui.widgets.toggle_switch import ToggleSwitch


class SettingsPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.sig_db = SignatureDatabase()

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
        content_layout.addLayout(self._section_head("General settings"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_general_settings())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Excluded folders"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_exclusions())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Virus definitions"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_definitions())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("About"))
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

    def _section_head(self, title):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        return row

    def _build_general_settings(self):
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
            lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: {TEXT};")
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

        add_toggle_row(
            "Auto-quarantine threats",
            "auto_quarantine",
            "Automatically move detected threats to quarantine",
        )
        add_toggle_row(
            "Scan large files",
            "scan_large_files",
            "Include files larger than 100MB in scans",
        )
        add_toggle_row(
            "Scan cache",
            "scan_cache_enabled",
            "Cache unchanged clean file metadata to speed up repeat scans",
        )
        add_toggle_row(
            "Notifications",
            "notifications",
            "Show system tray alerts when real-time protection detects threats",
        )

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

        remove_btn = QPushButton("Remove Selected")
        remove_btn.setProperty("class", "secondaryBtn")
        remove_btn.setStyleSheet(f"color: {CORAL};")
        remove_btn.setCursor(QCursor(Qt.PointingHandCursor))
        remove_btn.clicked.connect(self._remove_excluded_folder)
        header.addWidget(remove_btn)

        add_btn = QPushButton("Add Folder")
        add_btn.setStyleSheet(
            f"background-color: {MINT}; color: #062017; border: none; border-radius: 6px;"
            " padding: 6px 14px; font-weight: 700; font-size: 12px;"
        )
        add_btn.setCursor(QCursor(Qt.PointingHandCursor))
        add_btn.clicked.connect(self._add_excluded_folder)
        header.addWidget(add_btn)
        lay.addLayout(header)

        self.exclusions_list = QListWidget()
        self.exclusions_list.setObjectName("excludeList")
        self.exclusions_list.setAlternatingRowColors(True)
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
        self.definitions_info_lbl = QLabel()
        self.definitions_info_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        self.definitions_info_lbl.setWordWrap(True)
        info_row.addWidget(self.definitions_info_lbl)
        info_row.addStretch()
        lay.addLayout(info_row)

        self._refresh_definitions_label()

        update_btn = QPushButton("Reload & Verify Definitions")
        update_btn.setStyleSheet(
            f"background-color: {MINT}; color: #062017; border: none; border-radius: 6px;"
            " padding: 10px 20px; font-weight: 700; font-size: 13px;"
        )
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

        title = QLabel("Sentinel Open-Source Security Suite")
        title.setStyleSheet(
            f"font-family: '{FONT_DISPLAY}'; font-size: 18px; font-weight: 700; color: {TEXT};"
        )
        lay.addWidget(title)

        version = QLabel("Version 1.0.0 — All modules unlocked under GPL-3.0")
        version.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        lay.addWidget(version)

        lay.addSpacing(8)

        eicar_title = QLabel("EICAR Test File")
        eicar_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {TEXT};")
        lay.addWidget(eicar_title)

        eicar_desc = QLabel(
            "To test Sentinel's detection capabilities, create a text file containing:\n\n"
            f"{EICAR_STRING.decode('ascii')}\n\n"
            "Then run a Quick or Custom scan. Sentinel detects this as a safe test threat."
        )
        eicar_desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        eicar_desc.setWordWrap(True)
        eicar_desc.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(eicar_desc)

        return card

    def refresh_data(self):
        self._refresh_exclusions()
        self._refresh_definitions_label()
        for key, toggle in self.toggles.items():
            toggle.blockSignals(True)
            toggle.setChecked(bool(getattr(self.main_window.settings, key)))
            toggle.blockSignals(False)

    def _refresh_definitions_label(self):
        summary = self.sig_db.get_summary()
        last_update = self.main_window.settings.last_definition_update
        updated_str = f" | Last verified: {last_update}" if last_update else ""
        self.definitions_info_lbl.setText(
            f"Build: {summary['version']} | Total signatures: {summary['total']} "
            f"(Hashes: {summary['hashes'] + summary['known_hashes']}, "
            f"YARA rules: {summary['yara_rules']}, "
            f"Extensions/Behavioral: {summary['extensions'] + summary['double_extensions'] + summary['behavioral']})"
            f"{updated_str}"
        )

    def _on_setting_toggle(self, key, checked):
        setattr(self.main_window.settings, key, checked)

    def _add_excluded_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Exclude")
        if folder:
            self.main_window.settings.add_excluded_folder(folder)
            self._refresh_exclusions()

    def _remove_excluded_folder(self):
        item = self.exclusions_list.currentItem()
        if not item:
            QMessageBox.information(self, "No Selection", "Select an excluded folder to remove.")
            return
        folder = item.text()
        self.main_window.settings.remove_excluded_folder(folder)
        self._refresh_exclusions()

    def _refresh_exclusions(self):
        self.exclusions_list.clear()
        for folder in self.main_window.settings.excluded_folders:
            self.exclusions_list.addItem(QListWidgetItem(folder))

    def _update_definitions(self):
        version = self.sig_db.reload()
        self.main_window.settings.mark_definitions_updated()
        self.main_window.logger.log_definitions_updated(version)
        self._refresh_definitions_label()
        status_page = self.main_window.pages.get("status")
        if status_page and hasattr(status_page, "_refresh_stats"):
            status_page._refresh_stats()
        QMessageBox.information(
            self, "Definitions Verified", f"Virus definitions reloaded (build {version})."
        )
