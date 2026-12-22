"""Scans page - scan types, scheduled scans, live progress, and scan history."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core import ScanEngine, ScanType, ThreatItem
from sentinel.core.constants import AMBER, AMBER_DIM, BLUE, BLUE_DIM, CORAL, MINT, MINT_DIM, TEXT, TEXT_DIM
from sentinel.ui.widgets.common import make_calendar_icon
from sentinel.ui.widgets.schedule_dialog import ScheduleScanDialog


class ScansPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.scanning = False
        self.scan_engine = None
        self.current_threats: list[ThreatItem] = []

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
        content_layout.addLayout(self._build_scan_types())
        content_layout.addSpacing(22)
        content_layout.addWidget(self._build_schedule_summary())
        content_layout.addSpacing(24)
        content_layout.addWidget(self._build_progress_section())
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_incomplete_section())
        content_layout.addSpacing(26)
        content_layout.addLayout(self._section_head("Scan results"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_results_table())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Scan history"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_history_table())
        content_layout.addStretch()

        layout.addWidget(scroll)
        self._refresh_schedules()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Scans")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()

        sched_btn = QPushButton("Manage Schedules")
        sched_btn.setProperty("class", "secondaryBtn")
        sched_btn.setIcon(make_calendar_icon(TEXT, 18))
        sched_btn.setIconSize(QSize(18, 18))
        sched_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        sched_btn.clicked.connect(self._open_schedule_dialog)
        row.addWidget(sched_btn)
        return row

    def _section_head(self, title):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        return row

    def _build_scan_types(self):
        grid = QGridLayout()
        grid.setSpacing(16)
        for col in range(3):
            grid.setColumnStretch(col, 1)

        quick_card = self._scan_type_card(
            "search",
            "Quick Scan",
            "Scan Downloads, Desktop, Documents, and Temp folders.",
            MINT_DIM,
            MINT,
            self.start_quick_scan,
        )
        full_card = self._scan_type_card(
            "folder",
            "Full Scan",
            "Scan all local drives and user-accessible directories.",
            BLUE_DIM,
            BLUE,
            self.start_full_scan,
        )
        custom_card = self._scan_type_card(
            "folder",
            "Custom Scan",
            "Select specific folders to scan.",
            AMBER_DIM,
            AMBER,
            self.start_custom_scan,
        )

        grid.addWidget(quick_card, 0, 0)
        grid.addWidget(full_card, 0, 1)
        grid.addWidget(custom_card, 0, 2)

        return grid

    def _scan_type_card(self, icon_name, title, desc, bg_dim, color, on_click):
        from sentinel.ui.widgets.common import QuickCard

        return QuickCard(icon_name, bg_dim, color, title, desc, on_click=on_click)

    def _build_schedule_summary(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QHBoxLayout(card)
        lay.setContentsMargins(24, 18, 24, 18)
        lay.setSpacing(14)

        col = QVBoxLayout()
        col.setSpacing(3)
        title = QLabel("Scheduled Scans")
        title.setStyleSheet(f"color: {TEXT}; font-size: 14px; font-weight: 700;")
        self.schedule_summary_lbl = QLabel("No scheduled scans configured.")
        self.schedule_summary_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12.5px;")
        col.addWidget(title)
        col.addWidget(self.schedule_summary_lbl)

        btn = QPushButton("Schedule Scan")
        btn.setObjectName("scheduleBtn")
        btn.setMinimumSize(176, 44)
        btn.setIcon(make_calendar_icon(TEXT, 18))
        btn.setIconSize(QSize(18, 18))
        btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        btn.clicked.connect(self._open_schedule_dialog)

        lay.addLayout(col, 1)
        lay.addWidget(btn)
        return card

    def _build_progress_section(self):
        card = QFrame()
        card.setObjectName("heroCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(36, 28, 36, 28)
        lay.setSpacing(14)

        header = QHBoxLayout()
        self.progress_title = QLabel("Ready to scan")
        self.progress_title.setObjectName("heroTitle")
        self.progress_title.setStyleSheet("font-size: 21px;")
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
        self.stop_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)
        actions.addStretch()
        actions.addWidget(self.stop_btn)
        lay.addLayout(actions)

        self.completeness_banner = QLabel("")
        self.completeness_banner.setObjectName("scanCompletenessBanner")
        self.completeness_banner.setWordWrap(True)
        self.completeness_banner.setVisible(False)
        lay.addWidget(self.completeness_banner)

        return card

    def _build_incomplete_section(self):
        self.incomplete_section = QFrame()
        self.incomplete_section.setObjectName("statsCard")
        self.incomplete_section.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(self.incomplete_section)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        head = QLabel("Incomplete / uninspected items")
        head.setStyleSheet(f"color: {AMBER}; font-size: 13.5px; font-weight: 700;")
        lay.addWidget(head)

        self.incomplete_reasons_lbl = QLabel("")
        self.incomplete_reasons_lbl.setObjectName("incompleteReasonsSummary")
        self.incomplete_reasons_lbl.setWordWrap(True)
        self.incomplete_reasons_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        lay.addWidget(self.incomplete_reasons_lbl)

        self.incomplete_table = QTableWidget()
        self.incomplete_table.setObjectName("incompleteOutcomesTable")
        self.incomplete_table.setColumnCount(3)
        self.incomplete_table.setHorizontalHeaderLabels(["File Path", "Status", "Reason"])
        self.incomplete_table.verticalHeader().setVisible(False)
        self.incomplete_table.setAlternatingRowColors(True)
        self.incomplete_table.setMinimumHeight(110)
        self.incomplete_table.setMaximumHeight(200)
        self.incomplete_table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.incomplete_table)

        self.incomplete_section.setVisible(False)
        return self.incomplete_section

    def _build_results_table(self):
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(6)
        self.results_table.setHorizontalHeaderLabels(
            ["File Path", "Threat Type", "Severity", "Status", "Date", "Actions"]
        )
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setMinimumHeight(170)
        self.results_table.horizontalHeader().setStretchLastSection(True)
        return self.results_table

    def _build_history_table(self):
        self.history_table = QTableWidget()
        self.history_table.setColumnCount(6)
        self.history_table.setHorizontalHeaderLabels(
            ["Date", "Type", "Files Checked", "Threats Found", "Outcome", "Duration"]
        )
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.setAlternatingRowColors(True)
        self.history_table.setMinimumHeight(180)
        self.history_table.horizontalHeader().setStretchLastSection(True)
        self._refresh_history()
        return self.history_table

    def _open_schedule_dialog(self):
        dlg = ScheduleScanDialog(
            self.main_window.scheduler,
            parent=self,
            on_changed=self._refresh_schedules,
        )
        dlg.exec()

    def _refresh_schedules(self):
        schedules = self.main_window.scheduler.get_all_schedules()
        upcoming = self.main_window.scheduler.get_upcoming_scans(limit=1)
        if not schedules:
            self.schedule_summary_lbl.setText("No scheduled scans configured.")
        elif upcoming:
            nxt, nxt_dt = upcoming[0]
            self.schedule_summary_lbl.setText(
                f"{len(schedules)} schedule(s) configured • Next: "
                f"{nxt.scan_type.value.capitalize()} ({nxt.frequency.value}) at "
                f"{nxt_dt.strftime('%Y-%m-%d %H:%M')}"
            )
        else:
            self.schedule_summary_lbl.setText(
                f"{len(schedules)} schedule(s) configured (currently paused)."
            )

    def refresh_data(self):
        self._refresh_history()
        self._refresh_schedules()

    def start_quick_scan(self):
        self._start_scan(ScanType.QUICK)

    def start_full_scan(self):
        self._start_scan(ScanType.FULL)

    def start_custom_scan(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Scan")
        if folder:
            self._start_scan(ScanType.CUSTOM, custom_path=folder)

    def _start_scan(
        self,
        scan_type: ScanType,
        custom_path: str = None,
        *,
        low_priority: bool | None = None,
    ):
        if self.scanning:
            return

        self.scanning = True
        self.current_threats = []
        self.results_table.setRowCount(0)
        self.completeness_banner.setVisible(False)
        self.completeness_banner.setText("")
        self.incomplete_section.setVisible(False)
        self.incomplete_table.setRowCount(0)
        self.incomplete_reasons_lbl.setText("")
        self.progress_title.setText(f"{scan_type.value.capitalize()} scan in progress...")
        self.progress_bar.setValue(0)
        self.current_file_lbl.setText("Initializing...")
        self.progress_pct_lbl.setText("0%")
        self.stop_btn.setEnabled(True)

        self.main_window.logger.log_scan_started(scan_type.value)

        self.scan_engine = ScanEngine(
            scan_type,
            custom_path=custom_path,
            settings=self.main_window.settings,
            logger=self.main_window.logger,
            quarantine=self.main_window.quarantine,
            low_priority=low_priority,
        )
        self.scan_engine.progress.connect(self._on_scan_progress, Qt.ConnectionType.QueuedConnection)
        self.scan_engine.threat_found.connect(self._on_threat_found, Qt.ConnectionType.QueuedConnection)
        self.scan_engine.finished.connect(self._on_scan_finished, Qt.ConnectionType.QueuedConnection)
        self.scan_engine.start()

    def stop_scan(self):
        if self.scan_engine:
            self.scan_engine.stop()

    def _on_scan_progress(self, pct, current_file):
        self.progress_bar.setValue(pct)
        self.progress_pct_lbl.setText(f"{pct}%")
        self.current_file_lbl.setText(current_file)

    def _on_threat_found(self, threat: ThreatItem):
        self.current_threats.append(threat)
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        self.results_table.setItem(row, 0, QTableWidgetItem(threat.path))
        self.results_table.setItem(row, 1, QTableWidgetItem(threat.threat_type.value))
        self.results_table.setItem(row, 2, QTableWidgetItem(threat.severity))
        self.results_table.setItem(row, 3, QTableWidgetItem(threat.action))
        self.results_table.setItem(row, 4, QTableWidgetItem(datetime.now().strftime("%Y-%m-%d %H:%M")))

        actions_widget = QWidget()
        actions_lay = QHBoxLayout(actions_widget)
        actions_lay.setContentsMargins(4, 2, 4, 2)
        actions_lay.setSpacing(6)

        if threat.action == "detected" and Path(threat.path).exists():
            q_btn = QPushButton("Quarantine")
            q_btn.setProperty("class", "actionBtn")
            q_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            q_btn.clicked.connect(lambda _, r=row, t=threat: self._quarantine_threat(r, t))

            d_btn = QPushButton("Delete")
            d_btn.setProperty("class", "actionBtn")
            d_btn.setStyleSheet(f"color: {CORAL};")
            d_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            d_btn.clicked.connect(lambda _, r=row, t=threat: self._delete_threat(r, t))

            actions_lay.addWidget(q_btn)
            actions_lay.addWidget(d_btn)
        else:
            done_lbl = QLabel(threat.action.capitalize())
            done_lbl.setStyleSheet(f"color: {MINT}; font-size: 11px;")
            actions_lay.addWidget(done_lbl)

        actions_lay.addStretch()
        self.results_table.setCellWidget(row, 5, actions_widget)

    def _quarantine_threat(self, row: int, threat: ThreatItem):
        target = Path(threat.path)
        record = self.main_window.quarantine.quarantine(
            target, threat.threat_type.value, threat.reason
        )
        if record:
            threat.action = "quarantined"
            self.main_window.logger.log_threat_quarantined(target.name)
            self.results_table.setItem(row, 3, QTableWidgetItem("quarantined"))
            lbl = QLabel("Quarantined")
            lbl.setStyleSheet(f"color: {MINT}; font-size: 11px;")
            self.results_table.setCellWidget(row, 5, lbl)
            self.main_window.update_quarantine_badge()
            q_page = self.main_window.pages.get("quarantine")
            if q_page and hasattr(q_page, "_refresh_quarantine"):
                q_page._refresh_quarantine()
            status_page = self.main_window.pages.get("status")
            if status_page and hasattr(status_page, "_refresh_stats"):
                status_page._refresh_stats()
        else:
            QMessageBox.warning(self, "Quarantine Failed", f"Could not quarantine {target.name}.")

    def _delete_threat(self, row: int, threat: ThreatItem):
        target = Path(threat.path)
        if target.is_symlink():
            QMessageBox.warning(
                self,
                "Delete Blocked",
                f"Refusing to delete symbolic link target: {target.name}",
            )
            return
        reply = QMessageBox.question(
            self,
            "Delete Threat",
            f"Permanently delete {target.name}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            try:
                if target.exists() and not target.is_symlink():
                    target.unlink()
                threat.action = "deleted"
                self.main_window.logger.log("WARN", f"Deleted threat file {target.name}")
                self.results_table.setItem(row, 3, QTableWidgetItem("deleted"))
                lbl = QLabel("Deleted")
                lbl.setStyleSheet(f"color: {CORAL}; font-size: 11px;")
                self.results_table.setCellWidget(row, 5, lbl)
            except OSError as exc:
                QMessageBox.warning(self, "Delete Failed", str(exc))

    def _on_scan_finished(self, report):
        self.scanning = False
        summary = getattr(self.scan_engine, "last_summary", None) if self.scan_engine else None
        extra_notes = []
        skipped_cnt = (
            (summary.skipped + summary.inaccessible + summary.unsupported + summary.error)
            if summary is not None
            else (
                getattr(report, "skipped_files", 0)
                + getattr(report, "inaccessible_files", 0)
                + getattr(report, "error_files", 0)
            )
        )
        cancelled_cnt = summary.cancelled if summary is not None else 0
        if skipped_cnt > 0:
            extra_notes.append(f"{skipped_cnt:,} skipped/inaccessible/error")
        if cancelled_cnt > 0:
            extra_notes.append(f"{cancelled_cnt:,} cancelled")
        is_cancelled = bool(getattr(report, "cancelled", False))
        is_complete = bool(getattr(report, "inspection_complete", True)) and not is_cancelled
        cov_ratio = getattr(report, "coverage_ratio", None)
        if cov_ratio is not None and float(cov_ratio) < 1.0:
            extra_notes.append(f"coverage={float(cov_ratio):.0%}")
        if not is_complete and not extra_notes:
            inc = getattr(report, "incomplete_files", 0)
            extra_notes.append(f"{inc:,} incomplete" if inc > 0 else getattr(report, "completeness", "partial"))
        suffix = f" ({', '.join(extra_notes)})" if extra_notes else ""
        if is_cancelled:
            prefix = "Scan cancelled"
        elif not is_complete:
            prefix = "Scan incomplete"
        else:
            prefix = "Scan completed"
        self.progress_title.setText(
            f"{prefix} — {report.files_checked:,} files checked{suffix}, {report.threats_found} threat(s)"
        )
        reasons_map = dict(getattr(report, "incomplete_reasons", {}) or {})
        if not reasons_map and summary is not None:
            reasons_map = dict(getattr(summary, "incomplete_reason_counts", {}) or {})
        if is_cancelled and not reasons_map:
            reasons_map["scan_cancelled"] = 1
        reasons_summary = ", ".join(
            f"{k} ({v})" for k, v in sorted(reasons_map.items(), key=lambda kv: (-kv[1], kv[0]))[:6]
        )
        incomplete_items = list(getattr(report, "incomplete_items", []) or [])
        if is_cancelled or not is_complete:
            outcome_label = "Cancelled" if is_cancelled else "Incomplete"
            detail = f" Reasons: {reasons_summary}." if reasons_summary else ""
            self.completeness_banner.setStyleSheet(
                f"color: {AMBER}; font-size: 12.5px; font-weight: 600; "
                f"background: {AMBER_DIM}; padding: 8px 12px; border-radius: 6px;"
            )
            self.completeness_banner.setText(
                f"{outcome_label}: Not all targeted items were fully inspected — do not treat 0 threats as clean.{detail}"
            )
            self.completeness_banner.setVisible(True)
            if incomplete_items or reasons_summary:
                self.incomplete_reasons_lbl.setText(
                    f"Reason breakdown: {reasons_summary}" if reasons_summary else "Some items could not be fully inspected."
                )
                self.incomplete_table.setRowCount(0)
                for inc_item in incomplete_items[:25]:
                    r_idx = self.incomplete_table.rowCount()
                    self.incomplete_table.insertRow(r_idx)
                    self.incomplete_table.setItem(r_idx, 0, QTableWidgetItem(str(inc_item.get("path", ""))))
                    self.incomplete_table.setItem(r_idx, 1, QTableWidgetItem(str(inc_item.get("status", ""))))
                    self.incomplete_table.setItem(r_idx, 2, QTableWidgetItem(str(inc_item.get("reason", ""))))
                self.incomplete_section.setVisible(True)
        else:
            self.completeness_banner.setStyleSheet(
                f"color: {MINT}; font-size: 12.5px; font-weight: 600; "
                f"background: {MINT_DIM}; padding: 8px 12px; border-radius: 6px;"
            )
            self.completeness_banner.setText("All targeted items were completely inspected.")
            self.completeness_banner.setVisible(True)
            self.incomplete_section.setVisible(False)

        self.stop_btn.setEnabled(False)
        self.progress_bar.setValue(100)
        self.progress_pct_lbl.setText("100%")

        self.main_window.logger.log_scan_completed(
            report.scan_type.value, report.files_checked, report.threats_found
        )
        history_completeness = "cancelled" if is_cancelled else ("complete" if is_complete else str(getattr(report, "completeness", "partial")))
        history_incomplete = int(getattr(report, "incomplete_files", 0) or skipped_cnt)
        self.main_window.db.add_scan_history(
            report.scan_type.value,
            report.files_checked,
            report.threats_found,
            report.duration_seconds,
            report.started_at,
            report.finished_at,
            completeness=history_completeness,
            incomplete_files=history_incomplete,
            incomplete_summary=reasons_summary,
        )
        self.main_window.db.increment_stat("files_checked_total", report.files_checked)

        self._refresh_history()
        self.main_window.update_quarantine_badge()

        status_page = self.main_window.pages.get("status")
        if status_page and hasattr(status_page, "_refresh_stats"):
            status_page._refresh_stats()
        quarantine_page = self.main_window.pages.get("quarantine")
        if quarantine_page and hasattr(quarantine_page, "_refresh_quarantine"):
            quarantine_page._refresh_quarantine()
        if report.threats_found > 0 and hasattr(self.main_window, "notify_desktop"):
            self.main_window.notify_desktop(
                "Sentinel Threat Detected",
                f"{report.threats_found} threat(s) detected. Click to open Quarantine.",
                target_page="quarantine",
            )

    def _refresh_history(self):
        history = self.main_window.db.get_scan_history(50)
        self.history_table.setUpdatesEnabled(False)
        try:
            self.history_table.setRowCount(0)
            for record in history:
                row = self.history_table.rowCount()
                self.history_table.insertRow(row)
                self.history_table.setItem(
                    row, 0, QTableWidgetItem(record.started_at.strftime("%Y-%m-%d %H:%M"))
                )
                self.history_table.setItem(row, 1, QTableWidgetItem(record.scan_type.capitalize()))
                self.history_table.setItem(row, 2, QTableWidgetItem(f"{record.files_checked:,}"))
                self.history_table.setItem(row, 3, QTableWidgetItem(str(record.threats_found)))

                comp = str(getattr(record, "completeness", "complete") or "complete")
                inc_n = int(getattr(record, "incomplete_files", 0) or 0)
                outcome_text = comp.capitalize() if inc_n == 0 else f"{comp.capitalize()} ({inc_n:,} inc.)"
                outcome_item = QTableWidgetItem(outcome_text)
                inc_summary = str(getattr(record, "incomplete_summary", "") or "")
                if inc_summary:
                    outcome_item.setToolTip(inc_summary)
                self.history_table.setItem(row, 4, outcome_item)

                mins = int(record.duration_seconds // 60)
                secs = int(record.duration_seconds % 60)
                duration = f"{mins}m {secs}s" if mins > 0 else f"{secs}s"
                self.history_table.setItem(row, 5, QTableWidgetItem(duration))
        finally:
            self.history_table.setUpdatesEnabled(True)
