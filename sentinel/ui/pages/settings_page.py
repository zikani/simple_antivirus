"""Settings page - General Settings, Advanced Settings, exclusions, and definitions."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import (
    BLUE,
    CORAL,
    EICAR_STRING,
    FONT_DISPLAY,
    FONT_MONO,
    MINT,
    MINT_DIM,
    TEXT,
    TEXT_DIM,
)
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker
from sentinel.ui.widgets.common import hline, make_icon_label
from sentinel.ui.widgets.toggle_switch import ToggleSwitch


class SettingsPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.sig_db = SignatureDatabase()
        self.toggles: dict[str, ToggleSwitch] = {}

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

        content_layout.addLayout(self._section_head("Advanced settings"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_advanced_settings())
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
        row.setSpacing(12)
        icon_lbl = make_icon_label("settings_gear", MINT_DIM, MINT, size=44, glyph_size=28)
        title = QLabel("Settings")
        title.setObjectName("pageTitle")
        row.addWidget(icon_lbl)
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

    def _add_toggle_row(self, parent_layout: QVBoxLayout, label: str, key: str, description: str):
        row = QHBoxLayout()
        row.setContentsMargins(0, 6, 0, 6)

        col = QVBoxLayout()
        col.setSpacing(2)
        lbl = QLabel(label)
        lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: {TEXT};")
        desc = QLabel(description)
        desc.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        desc.setWordWrap(True)
        col.addWidget(lbl)
        col.addWidget(desc)

        toggle = ToggleSwitch(checked=bool(getattr(self.main_window.settings, key)))
        toggle.toggled.connect(lambda c, k=key: self._on_setting_toggle(k, c))
        self.toggles[key] = toggle

        row.addLayout(col, 1)
        row.addWidget(toggle)
        parent_layout.addLayout(row)

    def _build_general_settings(self):
        card = QWidget()
        card.setObjectName("statsCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(10)

        self._add_toggle_row(
            lay,
            "Auto-quarantine threats",
            "auto_quarantine",
            "Automatically isolate detected threats inside Sentinel's quarantine vault.",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Enable real-time shield on launch",
            "realtime_on_startup",
            "Automatically activate File System Shield background monitoring when Sentinel starts.",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Start minimized to system tray",
            "start_minimized",
            "Launch Sentinel silently into the system tray without opening the main window.",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Minimize to tray when closing window",
            "minimize_to_tray",
            "Keep background shields and scheduled scans running when closing the window.",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Desktop threat notifications",
            "notifications",
            "Display system tray alerts when real-time monitoring detects suspicious files.",
        )

        return card

    def _build_advanced_settings(self):
        card = QWidget()
        card.setObjectName("statsCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        # Max file size limit
        size_row = QHBoxLayout()
        size_col = QVBoxLayout()
        size_col.setSpacing(2)
        size_lbl = QLabel("Maximum scan file size")
        size_lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: {TEXT};")
        size_desc = QLabel(
            "Skip files larger than this limit during scans unless 'Scan large files' is enabled."
        )
        size_desc.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        size_desc.setWordWrap(True)
        size_col.addWidget(size_lbl)
        size_col.addWidget(size_desc)

        self.max_size_spin = QSpinBox()
        self.max_size_spin.setRange(10, 1024)
        self.max_size_spin.setSuffix(" MB")
        self.max_size_spin.setValue(self.main_window.settings.max_file_size_mb)
        self.max_size_spin.valueChanged.connect(self._on_max_size_changed)

        size_row.addLayout(size_col, 1)
        size_row.addWidget(self.max_size_spin)
        lay.addLayout(size_row)
        lay.addWidget(hline())

        self._add_toggle_row(
            lay,
            "Scan large files",
            "scan_large_files",
            "Override the maximum file size cap and inspect oversized archives or installers.",
        )
        lay.addWidget(hline())

        # Heuristic sensitivity
        heur_row = QHBoxLayout()
        heur_col = QVBoxLayout()
        heur_col.setSpacing(2)
        heur_lbl = QLabel("Heuristic sensitivity")
        heur_lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: {TEXT};")
        heur_desc = QLabel(
            "Controls executable size thresholds in high-risk folders (Low: <50 KB, Medium: <100 KB, High: <2 MB)."
        )
        heur_desc.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        heur_desc.setWordWrap(True)
        heur_col.addWidget(heur_lbl)
        heur_col.addWidget(heur_desc)

        self.sensitivity_combo = QComboBox()
        self.sensitivity_combo.addItems(["Low", "Medium", "High"])
        current_sens = self.main_window.settings.heuristic_sensitivity.capitalize()
        self.sensitivity_combo.setCurrentText(current_sens)
        self.sensitivity_combo.currentTextChanged.connect(self._on_sensitivity_changed)

        heur_row.addLayout(heur_col, 1)
        heur_row.addWidget(self.sensitivity_combo)
        lay.addLayout(heur_row)
        lay.addWidget(hline())

        self._add_toggle_row(
            lay,
            "Enable YARA signature rules",
            "yara_enabled",
            "Run compiled YARA pattern matching rules against scanned files.",
        )
        lay.addWidget(hline())

        self._add_toggle_row(
            lay,
            "Enable behavioral name & port matching",
            "behavioral_enabled",
            "Flag suspicious process naming patterns and risky socket ports during scans.",
        )
        lay.addWidget(hline())

        # Clean-file scan cache + clear cache action
        cache_row = QHBoxLayout()
        cache_col = QVBoxLayout()
        cache_col.setSpacing(2)
        cache_lbl = QLabel("Clean-file metadata cache")
        cache_lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: {TEXT};")
        cache_desc = QLabel(
            "Cache clean file size/mtime metadata in memory to accelerate repeat scans."
        )
        cache_desc.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        cache_desc.setWordWrap(True)
        cache_col.addWidget(cache_lbl)
        cache_col.addWidget(cache_desc)

        clear_cache_btn = QPushButton("Clear Cache")
        clear_cache_btn.setProperty("class", "secondaryBtn")
        clear_cache_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        clear_cache_btn.clicked.connect(self._clear_scan_cache)

        cache_toggle = ToggleSwitch(checked=self.main_window.settings.scan_cache_enabled)
        cache_toggle.toggled.connect(lambda c: self._on_setting_toggle("scan_cache_enabled", c))
        self.toggles["scan_cache_enabled"] = cache_toggle

        cache_row.addLayout(cache_col, 1)
        cache_row.addWidget(clear_cache_btn)
        cache_row.addSpacing(8)
        cache_row.addWidget(cache_toggle)
        lay.addLayout(cache_row)
        lay.addWidget(hline())

        self._add_toggle_row(
            lay,
            "Verbose local diagnostics logging",
            "local_diagnostics",
            "Record detailed scan roots and file queue counts in Sentinel's local SQLite log.",
        )
        lay.addWidget(hline())

        # Excluded file extensions
        ext_col = QVBoxLayout()
        ext_col.setSpacing(6)
        ext_lbl = QLabel("Excluded file extensions")
        ext_lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: {TEXT};")
        ext_desc = QLabel("Comma-separated extensions skipped by scans and real-time shield (e.g. .iso, .vmdk, .log).")
        ext_desc.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        ext_desc.setWordWrap(True)
        ext_col.addWidget(ext_lbl)
        ext_col.addWidget(ext_desc)

        ext_input_row = QHBoxLayout()
        self.extensions_edit = QLineEdit()
        self.extensions_edit.setPlaceholderText(".iso, .vmdk, .img")
        self.extensions_edit.setText(", ".join(self.main_window.settings.excluded_extensions))
        save_ext_btn = QPushButton("Save Extensions")
        save_ext_btn.setProperty("class", "secondaryBtn")
        save_ext_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        save_ext_btn.clicked.connect(self._save_excluded_extensions)
        ext_input_row.addWidget(self.extensions_edit, 1)
        ext_input_row.addWidget(save_ext_btn)
        ext_col.addLayout(ext_input_row)
        lay.addLayout(ext_col)
        lay.addWidget(hline())

        # Configuration management row
        cfg_row = QHBoxLayout()
        cfg_row.setSpacing(10)

        export_btn = QPushButton("Export Config")
        export_btn.setProperty("class", "secondaryBtn")
        export_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        export_btn.clicked.connect(self._export_config)

        import_btn = QPushButton("Import Config")
        import_btn.setProperty("class", "secondaryBtn")
        import_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        import_btn.clicked.connect(self._import_config)

        reset_btn = QPushButton("Reset Defaults")
        reset_btn.setProperty("class", "secondaryBtn")
        reset_btn.setStyleSheet(f"color: {CORAL};")
        reset_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        reset_btn.clicked.connect(self._reset_defaults)

        cfg_row.addWidget(export_btn)
        cfg_row.addWidget(import_btn)
        cfg_row.addStretch()
        cfg_row.addWidget(reset_btn)
        lay.addLayout(cfg_row)

        self.adv_status_lbl = QLabel("")
        self.adv_status_lbl.setStyleSheet(f"color: {MINT}; font-size: 11.5px;")
        self.adv_status_lbl.hide()
        lay.addWidget(self.adv_status_lbl)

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
        remove_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        remove_btn.clicked.connect(self._remove_excluded_folder)
        header.addWidget(remove_btn)

        add_btn = QPushButton("Add Folder")
        add_btn.setStyleSheet(
            f"background-color: {MINT}; color: #062017; border: none; border-radius: 6px;"
            " padding: 6px 14px; font-weight: 700; font-size: 12px;"
        )
        add_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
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
        info_row.setSpacing(12)
        info_row.addWidget(make_icon_label("refresh_sync", "rgba(76,141,255,34)", BLUE, size=40, glyph_size=26))
        self.definitions_info_lbl = QLabel()
        self.definitions_info_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        self.definitions_info_lbl.setWordWrap(True)
        info_row.addWidget(self.definitions_info_lbl, 1)
        lay.addLayout(info_row)

        self._refresh_definitions_label()

        update_btn = QPushButton("Reload & Verify Definitions")
        update_btn.setStyleSheet(
            f"background-color: {MINT}; color: #062017; border: none; border-radius: 6px;"
            " padding: 10px 20px; font-weight: 700; font-size: 13px;"
        )
        update_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        update_btn.clicked.connect(self._update_definitions)
        lay.addWidget(update_btn)

        return card

    def _build_about(self):
        card = QWidget()
        card.setObjectName("statsCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        head_row = QHBoxLayout()
        head_row.setSpacing(12)
        head_row.addWidget(make_icon_label("shield_check", MINT_DIM, MINT, size=44, glyph_size=28))
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("Sentinel Open-Source Security Suite")
        title.setStyleSheet(
            f"font-family: '{FONT_DISPLAY}'; font-size: 18px; font-weight: 700; color: {TEXT};"
        )
        version = QLabel("Version 1.0.0 — All modules unlocked under GPL-3.0")
        version.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        title_col.addWidget(title)
        title_col.addWidget(version)
        head_row.addLayout(title_col, 1)
        lay.addLayout(head_row)

        lay.addSpacing(8)

        eicar_title = QLabel("EICAR Test File")
        eicar_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {TEXT};")
        lay.addWidget(eicar_title)

        eicar_desc = QLabel(
            "To test Sentinel's detection capabilities, create a text file containing:\n\n"
            f"{EICAR_STRING.decode('ascii')}\n\n"
            "Then run a Quick or Custom scan. Sentinel detects this as a safe test threat."
        )
        eicar_desc.setStyleSheet(
            f"color: {TEXT_DIM}; font-family: '{FONT_MONO}'; font-size: 12px;"
        )
        eicar_desc.setWordWrap(True)
        eicar_desc.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(eicar_desc)

        return card

    def refresh_data(self):
        self._refresh_exclusions()
        self._refresh_definitions_label()
        for key, toggle in self.toggles.items():
            toggle.blockSignals(True)
            toggle.setChecked(bool(getattr(self.main_window.settings, key)))
            toggle.blockSignals(False)

        self.max_size_spin.blockSignals(True)
        self.max_size_spin.setValue(self.main_window.settings.max_file_size_mb)
        self.max_size_spin.blockSignals(False)

        self.sensitivity_combo.blockSignals(True)
        self.sensitivity_combo.setCurrentText(
            self.main_window.settings.heuristic_sensitivity.capitalize()
        )
        self.sensitivity_combo.blockSignals(False)

        self.extensions_edit.setText(", ".join(self.main_window.settings.excluded_extensions))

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

    def _on_setting_toggle(self, key: str, checked: bool):
        setattr(self.main_window.settings, key, checked)
        self.main_window.logger.log("INFO", f"Updated setting '{key}' -> {checked}")

    def _on_max_size_changed(self, value: int):
        self.main_window.settings.max_file_size_mb = value

    def _on_sensitivity_changed(self, text: str):
        self.main_window.settings.heuristic_sensitivity = text.lower()
        self.main_window.logger.log("INFO", f"Heuristic sensitivity set to {text.lower()}")

    def _clear_scan_cache(self):
        from sentinel.engine.scanning.cache import get_shared_scan_cache

        cleared_entries = get_shared_scan_cache().clear()
        checker = SignatureChecker(self.sig_db)
        checker.clear_cache()
        if hasattr(self.main_window, "realtime"):
            self.main_window.realtime.signature_checker.clear_cache()
            with self.main_window.realtime._lock:
                self.main_window.realtime._scanned_files.clear()
        self.main_window.logger.log(
            "INFO", f"Cleared shared clean-file scan cache ({cleared_entries} entries)"
        )
        self.adv_status_lbl.setText(
            f"Shared persistent scan cache cleared ({cleared_entries} cached file entries removed)."
        )
        self.adv_status_lbl.show()

    def _save_excluded_extensions(self):
        raw = self.extensions_edit.text()
        exts = [part.strip() for part in raw.split(",") if part.strip()]
        self.main_window.settings.excluded_extensions = exts
        self.extensions_edit.setText(", ".join(self.main_window.settings.excluded_extensions))
        self.main_window.logger.log(
            "INFO",
            f"Updated excluded extensions: {self.main_window.settings.excluded_extensions}",
        )
        self.adv_status_lbl.setText(
            f"Saved excluded extensions ({len(self.main_window.settings.excluded_extensions)} active)."
        )
        self.adv_status_lbl.show()

    def _export_config(self):
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Export Sentinel Configuration", "sentinel_config.json", "JSON Files (*.json)"
        )
        if not file_path:
            return
        try:
            self.main_window.settings.export_to(Path(file_path))
            QMessageBox.information(self, "Config Exported", f"Configuration saved to {file_path}.")
        except OSError as exc:
            QMessageBox.warning(self, "Export Failed", str(exc))

    def _import_config(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Import Sentinel Configuration", "", "JSON Files (*.json)"
        )
        if not file_path:
            return
        try:
            self.main_window.settings.import_from(Path(file_path))
            self.refresh_data()
            status_page = self.main_window.pages.get("status")
            if status_page:
                status_page._refresh_modules()
                status_page._update_protection_state()
            self.main_window.logger.log("INFO", f"Imported configuration from {Path(file_path).name}")
            QMessageBox.information(self, "Config Imported", "Configuration loaded successfully.")
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Import Failed", str(exc))

    def _reset_defaults(self):
        reply = QMessageBox.question(
            self,
            "Reset Default Settings",
            "Restore all General, Advanced, exclusion, and module settings to factory defaults?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.main_window.settings.reset_defaults()
        self.refresh_data()
        status_page = self.main_window.pages.get("status")
        if status_page:
            status_page._refresh_modules()
            status_page._update_protection_state()
        if hasattr(self.main_window, "_sync_tray_protection_state"):
            self.main_window._sync_tray_protection_state()
        self.main_window.logger.log("INFO", "Reset Sentinel settings to defaults")
        QMessageBox.information(self, "Defaults Restored", "All settings restored to defaults.")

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
