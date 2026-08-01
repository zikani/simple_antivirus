"""Scans page - scan types, live progress, and scan history."""

from datetime import datetime
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QProgressBar,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core import ScanEngine, ScanType, ThreatItem
from sentinel.core.constants import (
    AMBER,
    BLUE,
    CORAL,
    FONT_DISPLAY,
    FONT_MONO,
    LINE,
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


class ScansPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.scanning = False
        self.scan_engine = None
        self.current_threats = []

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
        content_layout.addLayout(self._build_scan_types())
        content_layout.addSpacing(28)
        content_layout.addWidget(self._build_progress_section())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Scan results", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_results_table())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Scan history", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_history_table())
        content_layout.addStretch()

        layout.addWidget(scroll)

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Scans")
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

    def _build_scan_types(self):
        grid = QGridLayout()
        grid.setSpacing(14)

        quick_card = self._scan_type_card(
            "search", "Quick Scan", "Scan Downloads, Desktop, Documents, and Temp folders.",
            MINT, self.start_quick_scan
        )
        full_card = self._scan_type_card(
            "folder", "Full Scan", "Scan all local drives and user-accessible directories.",
            BLUE, self.start_full_scan
        )
        custom_card = self._scan_type_card(
            "folder", "Custom Scan", "Select specific folders to scan.",
            AMBER, self.start_custom_scan
        )

        grid.addWidget(quick_card, 0, 0)
        grid.addWidget(full_card, 0, 1)
        grid.addWidget(custom_card, 0, 2)

        return grid

    def _scan_type_card(self, icon_name, title, desc, color, on_click):
        from sentinel.ui.widgets.common import QuickCard
        return QuickCard(icon_name, f"rgba({color},34)", color, title, desc, on_click=on_click)

    def _build_progress_section(self):
        card = QWidget()
        card.setObjectName("heroCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(40, 34, 40, 34)
        lay.setSpacing(16)

        header = QHBoxLayout()
        self.progress_title = QLabel("Ready to scan")
        self.progress_title.setObjectName("heroTitle")
        self.progress_title.setStyleSheet(f"font-size: 21px;")
        header.addWidget(self.progress_title)
        header.addStretch()
        lay.addLayout(header)

        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("scanBar")
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(6)
        self.progress_bar.setRange(0, 100)
        lay.addWidget(self.progress_bar)

        info_row = QHBoxLayout()
        self.current_file_lbl = QLabel("")
        self.current_file_lbl.setObjectName("scanFileLbl")
        self.progress_pct_lbl = QLabel("0%")
        self.progress_pct_lbl.setObjectName("scanPctLbl")
        info_row.addWidget(self.current_file_lbl)
        info_row.addStretch()
        info_row.addWidget(self.progress_pct_lbl)
        lay.addLayout(info_row)

        actions = QHBoxLayout()
        self.stop_btn = QPushButton("Stop Scan")
        self.stop_btn.setObjectName("scheduleBtn")
        self.stop_btn.setCursor(QCursor(Qt.PointingHandCursor))
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)
        actions.addStretch()
        actions.addWidget(self.stop_btn)
        lay.addLayout(actions)

        return card

    def _build_results_table(self):
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(5)
        self.results_table.setHorizontalHeaderLabels(["File Path", "Threat Type", "Severity", "Action", "Date"])
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setStyleSheet("""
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
        self.results_table.horizontalHeader().setStretchLastSection(True)
        return self.results_table

    def _build_history_table(self):
        self.history_table = QTableWidget()
        self.history_table.setColumnCount(5)
        self.history_table.setHorizontalHeaderLabels(["Date", "Type", "Files Checked", "Threats Found", "Duration"])
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.setAlternatingRowColors(True)
        self.history_table.setStyleSheet("""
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
        self.history_table.horizontalHeader().setStretchLastSection(True)
        self._refresh_history()
        return self.history_table

    def start_quick_scan(self):
        print("[DEBUG] Starting quick scan")
        self._start_scan(ScanType.QUICK)

    def start_full_scan(self):
        self._start_scan(ScanType.FULL)

    def start_custom_scan(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Scan")
        if folder:
            self._start_scan(ScanType.CUSTOM, custom_path=folder)

    def _start_scan(self, scan_type: ScanType, custom_path: str = None):
        print(f"[DEBUG] _start_scan called: scan_type={scan_type}, custom_path={custom_path}")
        if self.scanning:
            print("[DEBUG] Scan already in progress, returning")
            return

        self.scanning = True
        self.current_threats = []
        self.results_table.setRowCount(0)
        self.progress_title.setText(f"{scan_type.value.capitalize()} scan in progress...")
        self.progress_bar.setValue(0)
        self.current_file_lbl.setText("Initializing...")
        self.progress_pct_lbl.setText("0%")
        self.stop_btn.setEnabled(True)

        self.main_window.logger.log_scan_started(scan_type.value)

        print(f"[DEBUG] Creating ScanEngine...")
        self.scan_engine = ScanEngine(
            scan_type,
            custom_path=custom_path,
            settings=self.main_window.settings,
            logger=self.main_window.logger,
            quarantine=self.main_window.quarantine,
        )
        # Use queued connections for cross-thread signals
        print(f"[DEBUG] Connecting signals...")
        self.scan_engine.progress.connect(self._on_scan_progress, Qt.QueuedConnection)
        self.scan_engine.threat_found.connect(self._on_threat_found, Qt.QueuedConnection)
        self.scan_engine.finished.connect(self._on_scan_finished, Qt.QueuedConnection)
        print(f"[DEBUG] Starting scan engine...")
        self.scan_engine.start()

    def stop_scan(self):
        if self.scan_engine:
            self.scan_engine.stop()

    def _on_scan_progress(self, pct, current_file):
        print(f"[DEBUG] Scan progress: {pct}%, file: {current_file}")
        self.progress_bar.setValue(pct)
        self.progress_pct_lbl.setText(f"{pct}%")
        self.current_file_lbl.setText(current_file)

    def _on_threat_found(self, threat: ThreatItem):
        print(f"[DEBUG] Threat found: {threat.path}, type: {threat.threat_type}")
        self.current_threats.append(threat)
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        self.results_table.setItem(row, 0, QTableWidgetItem(threat.path))
        self.results_table.setItem(row, 1, QTableWidgetItem(threat.threat_type.value))
        self.results_table.setItem(row, 2, QTableWidgetItem(threat.severity))
        self.results_table.setItem(row, 3, QTableWidgetItem(threat.action))
        self.results_table.setItem(row, 4, QTableWidgetItem(datetime.now().strftime("%Y-%m-%d %H:%M")))

    def _on_scan_finished(self, report):
        print(f"[DEBUG] Scan finished: files_checked={report.files_checked}, threats_found={report.threats_found}")
        self.scanning = False
        self.progress_title.setText("Scan completed")
        self.stop_btn.setEnabled(False)
        self.progress_bar.setValue(100)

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

        self._refresh_history()
        self.main_window.update_quarantine_badge()

    def _refresh_history(self):
        history = self.main_window.db.get_scan_history(50)
        self.history_table.setRowCount(0)
        for record in history:
            row = self.history_table.rowCount()
            self.history_table.insertRow(row)
            self.history_table.setItem(row, 0, QTableWidgetItem(record.started_at.strftime("%Y-%m-%d %H:%M")))
            self.history_table.setItem(row, 1, QTableWidgetItem(record.scan_type.capitalize()))
            self.history_table.setItem(row, 2, QTableWidgetItem(f"{record.files_checked:,}"))
            self.history_table.setItem(row, 3, QTableWidgetItem(str(record.threats_found)))
            
            mins = int(record.duration_seconds // 60)
            secs = int(record.duration_seconds % 60)
            duration = f"{mins}m {secs}s" if mins > 0 else f"{secs}s"
            self.history_table.setItem(row, 4, QTableWidgetItem(duration))
