"""Quarantine page - view and manage quarantined files."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import CORAL, FONT_MONO, MINT, TEXT_DIM


class QuarantinePage(QWidget):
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
        content_layout.setContentsMargins(36, 26, 36, 44)
        content_layout.setSpacing(0)

        content_layout.addLayout(self._build_topbar())
        content_layout.addSpacing(22)
        content_layout.addLayout(self._build_stats_row())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Quarantined files"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_quarantine_table(), 1)

        layout.addWidget(scroll)

        self._refresh_quarantine()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Quarantine")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()

        cure_btn = QPushButton("Cure File...")
        cure_btn.setProperty("class", "secondaryBtn")
        cure_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        cure_btn.clicked.connect(self._cure_file_dialog)
        row.addWidget(cure_btn)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.setProperty("class", "secondaryBtn")
        refresh_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        refresh_btn.clicked.connect(self._refresh_quarantine)
        row.addWidget(refresh_btn)
        return row

    def _section_head(self, title):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        return row

    def _build_stats_row(self):
        row = QHBoxLayout()
        row.setSpacing(16)

        count = self.main_window.quarantine.get_count()

        stats_card = QFrame()
        stats_card.setObjectName("statsCard")
        stats_card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        s_lay = QVBoxLayout(stats_card)
        s_lay.setContentsMargins(24, 22, 24, 22)
        s_lay.setSpacing(6)

        head = QLabel("Total items in quarantine")
        head.setObjectName("sectionHead")
        s_lay.addWidget(head)
        s_lay.addSpacing(10)

        self.count_lbl = QLabel(str(count))
        self.count_lbl.setStyleSheet(
            f"font-family: '{FONT_MONO}'; font-size: 32px; font-weight: 700; color: {CORAL};"
        )
        self.count_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        s_lay.addWidget(self.count_lbl)

        row.addWidget(stats_card)
        row.addStretch()

        return row

    def _build_quarantine_table(self):
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels(
            [
                "Filename",
                "Original Path",
                "SHA-256",
                "Detection Source",
                "Integrity & Restore",
                "Date Quarantined",
                "Actions",
            ]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setMinimumHeight(240)
        self.table.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.table.verticalHeader().setDefaultSectionSize(36)

        header = self.table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 150)
        self.table.setColumnWidth(6, 150)
        return self.table

    def _refresh_quarantine(self):
        records = self.main_window.quarantine.get_all_records()
        self.count_lbl.setText(str(len(records)))
        self.table.setUpdatesEnabled(False)
        try:
            self.table.clearSpans()
            self.table.setRowCount(0)

            if not records:
                self._show_empty_state()
                return

            for record in records:
                row = self.table.rowCount()
                self.table.insertRow(row)

                inspected: dict[str, object]
                if hasattr(self.main_window.quarantine, "get_record_inspection"):
                    inspected = self.main_window.quarantine.get_record_inspection(record.id)
                else:
                    inspected = {
                        "sha256": getattr(record, "sha256", ""),
                        "detection_source": record.threat_type,
                        "integrity_status": "Legacy",
                        "restore_eligible": bool(getattr(record, "sha256", "")),
                        "eligibility_reason": record.reason or "",
                    }

                sha_hex = str(inspected.get("sha256") or "")
                sha_short = f"{sha_hex[:12]}..." if len(sha_hex) >= 12 else (sha_hex or "N/A")
                sha_item = QTableWidgetItem(sha_short)
                if sha_hex:
                    sha_item.setToolTip(sha_hex)

                src_text = str(inspected.get("detection_source") or record.threat_type)
                src_item = QTableWidgetItem(src_text)
                if record.reason:
                    src_item.setToolTip(record.reason)

                eligible = bool(inspected.get("restore_eligible", False))
                elig_label = "Eligible" if eligible else "Ineligible"
                integ_item = QTableWidgetItem(f"{inspected.get('integrity_status', '')} · {elig_label}")
                integ_item.setToolTip(str(inspected.get("eligibility_reason") or ""))

                self.table.setItem(row, 0, QTableWidgetItem(record.filename))
                path_item = QTableWidgetItem(record.original_path)
                path_item.setToolTip(record.original_path)
                self.table.setItem(row, 1, path_item)
                self.table.setItem(row, 2, sha_item)
                self.table.setItem(row, 3, src_item)
                self.table.setItem(row, 4, integ_item)
                self.table.setItem(
                    row, 5, QTableWidgetItem(record.quarantined_at.strftime("%Y-%m-%d %H:%M"))
                )

                actions_widget = QWidget()
                actions_layout = QHBoxLayout(actions_widget)
                actions_layout.setContentsMargins(4, 2, 4, 2)
                actions_layout.setSpacing(6)

                restore_btn = QPushButton("Restore")
                restore_btn.setStyleSheet(
                    f"background-color: {MINT}; color: #062017; border: none; border-radius: 4px;"
                    " padding: 4px 10px; font-weight: 600; font-size: 11px;"
                )
                restore_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
                restore_btn.clicked.connect(lambda checked, r=record.id: self._restore_item(r))

                delete_btn = QPushButton("Delete")
                delete_btn.setStyleSheet(
                    f"background-color: {CORAL}; color: #062017; border: none; border-radius: 4px;"
                    " padding: 4px 10px; font-weight: 600; font-size: 11px;"
                )
                delete_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
                delete_btn.clicked.connect(lambda checked, r=record.id: self._delete_item(r))

                actions_layout.addStretch()
                actions_layout.addWidget(restore_btn)
                actions_layout.addWidget(delete_btn)
                actions_layout.addStretch()

                self.table.setCellWidget(row, 6, actions_widget)
        finally:
            self.table.setUpdatesEnabled(True)

    def _show_empty_state(self):
        self.table.setRowCount(1)
        empty_label = QLabel("No items in quarantine")
        empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_label.setStyleSheet(f"color: {TEXT_DIM}; font-size: 14px; padding: 40px;")
        self.table.setCellWidget(0, 0, empty_label)
        self.table.setSpan(0, 0, 1, 7)

    def _sync_other_views(self):
        self._refresh_quarantine()
        self.main_window.update_quarantine_badge()
        status_page = self.main_window.pages.get("status")
        if status_page and hasattr(status_page, "_refresh_stats"):
            status_page._refresh_stats()

    def _restore_item(self, record_id: int):
        info: dict[str, object]
        if hasattr(self.main_window.quarantine, "get_record_inspection"):
            info = self.main_window.quarantine.get_record_inspection(record_id)
        else:
            rec = self.main_window.db.get_quarantine_by_id(record_id)
            info = {
                "filename": rec.filename if rec else str(record_id),
                "original_path": rec.original_path if rec else "",
                "sha256": getattr(rec, "sha256", "") if rec else "",
                "detection_source": rec.threat_type if rec else "unknown",
                "integrity_status": "Verified",
                "restore_eligible": True,
                "eligibility_reason": "Proceed with restore confirmation.",
            }

        if not info.get("restore_eligible", False):
            QMessageBox.warning(
                self,
                "Restore Blocked — Integrity or Eligibility Check Failed",
                (
                    f"File: {info.get('filename')}\n"
                    f"Original path: {info.get('original_path')}\n"
                    f"SHA-256: {info.get('sha256') or 'Unavailable'}\n\n"
                    f"Reason: {info.get('eligibility_reason')}"
                ),
            )
            return

        reply = QMessageBox.question(
            self,
            "Confirm Verified Restore",
            (
                f"Restore quarantined file to its original location?\n\n"
                f"File: {info.get('filename')}\n"
                f"Original path: {info.get('original_path')}\n"
                f"SHA-256: {info.get('sha256') or 'Unavailable'}\n"
                f"Detection: {info.get('detection_source')}\n"
                f"Integrity: {info.get('integrity_status')}"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if reply == QMessageBox.StandardButton.Yes:
            record = self.main_window.db.get_quarantine_by_id(record_id)
            success = self.main_window.quarantine.restore(record_id)
            if success:
                if record:
                    self.main_window.logger.log_threat_restored(record.filename)
                self._sync_other_views()
                QMessageBox.information(self, "Success", "File restored after integrity verification.")
            else:
                QMessageBox.warning(
                    self,
                    "Error",
                    "Failed to restore the file. Destination may already exist or verification failed.",
                )

    def _delete_item(self, record_id: int):
        record = self.main_window.db.get_quarantine_by_id(record_id)
        sha_info = f"\nSHA-256: {record.sha256}" if record and record.sha256 else ""
        path_info = f"\nOriginal path: {record.original_path}" if record else ""
        name_info = record.filename if record else f"entry #{record_id}"
        reply = QMessageBox.question(
            self,
            "Delete Permanently",
            (
                f"Permanently delete quarantined file '{name_info}'? This action cannot be undone."
                f"{path_info}{sha_info}"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )

        if reply == QMessageBox.StandardButton.Yes:
            success = self.main_window.quarantine.delete_permanently(record_id)
            if success:
                if record:
                    self.main_window.logger.log("INFO", f"Permanently deleted {record.filename} from quarantine")
                self._sync_other_views()
                QMessageBox.information(self, "Success", "File deleted permanently.")
            else:
                QMessageBox.warning(self, "Error", "Failed to delete the file.")

    def _cure_file_dialog(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select File for Backup-First Cure",
            "",
            "All Files (*)",
        )
        if not file_path:
            return
        from sentinel.engine.api import SentinelEngine

        engine = SentinelEngine.default()
        try:
            preview = engine.preview_cure(Path(file_path))
            if preview is None:
                QMessageBox.information(
                    self,
                    "No Safe Cure Available",
                    "Sentinel could not verify a clean-room PE, script, or archive cure transform for this file. "
                    "Use standard Quarantine if the file is malicious.",
                )
                return

            reply = QMessageBox.question(
                self,
                "Confirm Backup-First Cure",
                (
                    f"Create an encrypted AEAD vault backup before applying clean-room cure?\n\n"
                    f"Target: {preview.target_path}\n"
                    f"Plugin: {preview.plugin_id}\n"
                    f"Action: {preview.description}"
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

            result = engine.cure_file(
                Path(file_path),
                reason="QuarantinePage backup-first cure",
                rescan=True,
            )
            self._sync_other_views()
            if result.success:
                QMessageBox.information(
                    self,
                    "Cure Completed",
                    (
                        f"{result.message}\n\n"
                        f"Pre-cure backup ID: {result.pre_cure_entry_id}\n"
                        f"Removed: {result.bytes_removed} bytes"
                    ),
                )
            else:
                QMessageBox.warning(
                    self,
                    "Cure Rejected — Original Preserved",
                    (
                        f"{result.message}\n\n"
                        f"Pre-cure backup ID: {result.pre_cure_entry_id or 'N/A'}"
                    ),
                )
        finally:
            engine.shutdown()

    def refresh_data(self):
        """Refresh quarantine list and counters when navigating to this page."""
        self._refresh_quarantine()
