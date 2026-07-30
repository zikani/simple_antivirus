"""Quarantine page - view and manage quarantined files."""

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QMessageBox,
)

from sentinel.core.constants import CORAL, FONT_DISPLAY, MINT, TEXT_DIM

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
        content_layout.setContentsMargins(34, 22, 34, 40)
        content_layout.setSpacing(0)

        content_layout.addLayout(self._build_topbar())
        content_layout.addSpacing(22)
        content_layout.addLayout(self._build_stats_row())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Quarantined files", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_quarantine_table())
        content_layout.addStretch()

        layout.addWidget(scroll)

        self._refresh_quarantine()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Quarantine")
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

    def _build_stats_row(self):
        row = QHBoxLayout()
        row.setSpacing(16)

        count = self.main_window.quarantine.get_count()
        
        stats_card = QWidget()
        stats_card.setObjectName("statsCard")
        s_lay = QVBoxLayout(stats_card)
        s_lay.setContentsMargins(20, 20, 20, 20)
        s_lay.setSpacing(4)
        
        head = QLabel("Total items in quarantine")
        head.setObjectName("sectionHead")
        s_lay.addWidget(head)
        s_lay.addSpacing(10)
        
        count_lbl = QLabel(str(count))
        count_lbl.setStyleSheet(f"font-family: 'Consolas'; font-size: 32px; font-weight: 700; color: {CORAL};")
        count_lbl.setAlignment(Qt.AlignCenter)
        s_lay.addWidget(count_lbl)
        
        row.addWidget(stats_card)
        row.addStretch()
        
        return row

    def _build_quarantine_table(self):
        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels(["Filename", "Original Path", "Threat Type", "Date Quarantined", "Actions"])
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setStyleSheet("""
            QTableWidget {
                background: transparent;
                border: none;
                gridline-color: rgba(148,168,196,20);
            }
            QTableWidget::item {
                padding: 8px;
                color: #E7EDF5;
            }
            QTableWidget::item:selected {
                background: rgba(31,227,168,20);
            }
            QHeaderView::section {
                background: rgba(148,168,196,15);
                color: #8C9BB3;
                padding: 8px;
                border: none;
                border-bottom: 1px solid rgba(148,168,196,30);
            }
        """)
        self.table.horizontalHeader().setStretchLastSection(True)
        return self.table

    def _refresh_quarantine(self):
        records = self.main_window.quarantine.get_all_records()
        self.table.setRowCount(0)
        
        if not records:
            self._show_empty_state()
            return
        
        for record in records:
            row = self.table.rowCount()
            self.table.insertRow(row)
            
            self.table.setItem(row, 0, QTableWidgetItem(record.filename))
            self.table.setItem(row, 1, QTableWidgetItem(record.original_path))
            self.table.setItem(row, 2, QTableWidgetItem(record.threat_type))
            self.table.setItem(row, 3, QTableWidgetItem(record.quarantined_at.strftime("%Y-%m-%d %H:%M")))
            
            actions_widget = QWidget()
            actions_layout = QHBoxLayout(actions_widget)
            actions_layout.setContentsMargins(4, 2, 4, 2)
            actions_layout.setSpacing(6)
            
            restore_btn = QPushButton("Restore")
            restore_btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: {MINT};
                    color: #062017;
                    border: none;
                    border-radius: 4px;
                    padding: 4px 10px;
                    font-weight: 600;
                    font-size: 11px;
                }}
                QPushButton:hover {{
                    background-color: #3EF0BE;
                }}
            """)
            restore_btn.setCursor(QCursor(Qt.PointingHandCursor))
            restore_btn.clicked.connect(lambda checked, r=record.id: self._restore_item(r))
            
            delete_btn = QPushButton("Delete")
            delete_btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: {CORAL};
                    color: #062017;
                    border: none;
                    border-radius: 4px;
                    padding: 4px 10px;
                    font-weight: 600;
                    font-size: 11px;
                }}
                QPushButton:hover {{
                    background-color: #FF7688;
                }}
            """)
            delete_btn.setCursor(QCursor(Qt.PointingHandCursor))
            delete_btn.clicked.connect(lambda checked, r=record.id: self._delete_item(r))
            
            actions_layout.addWidget(restore_btn)
            actions_layout.addWidget(delete_btn)
            actions_layout.addStretch()
            
            self.table.setCellWidget(row, 4, actions_widget)

    def _show_empty_state(self):
        self.table.setRowCount(1)
        empty_label = QLabel("No items in quarantine")
        empty_label.setAlignment(Qt.AlignCenter)
        empty_label.setStyleSheet(f"color: {TEXT_DIM}; font-size: 14px; padding: 40px;")
        self.table.setCellWidget(0, 0, empty_label)
        self.table.setSpan(0, 0, 1, 5)

    def _restore_item(self, record_id: int):
        reply = QMessageBox.question(
            self,
            "Restore File",
            "Are you sure you want to restore this file? It will be moved back to its original location.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        
        if reply == QMessageBox.Yes:
            success = self.main_window.quarantine.restore(record_id)
            if success:
                record = self.main_window.db.get_quarantine_by_id(record_id)
                if record:
                    self.main_window.logger.log_threat_restored(record.filename)
                self._refresh_quarantine()
                self.main_window.update_quarantine_badge()
                QMessageBox.information(self, "Success", "File restored successfully.")
            else:
                QMessageBox.warning(self, "Error", "Failed to restore the file. It may have been moved or deleted.")

    def _delete_item(self, record_id: int):
        reply = QMessageBox.question(
            self,
            "Delete Permanently",
            "Are you sure you want to delete this file permanently? This action cannot be undone.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        
        if reply == QMessageBox.Yes:
            success = self.main_window.quarantine.delete_permanently(record_id)
            if success:
                self._refresh_quarantine()
                self.main_window.update_quarantine_badge()
                QMessageBox.information(self, "Success", "File deleted permanently.")
            else:
                QMessageBox.warning(self, "Error", "Failed to delete the file.")
