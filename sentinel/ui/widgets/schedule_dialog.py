"""Dialog for viewing, creating, toggling, and deleting scheduled scans."""

from __future__ import annotations

from PyQt6.QtCore import Qt, QTime
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTimeEdit,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import CORAL, FONT_DISPLAY, FONT_MONO, MINT, TEXT, TEXT_DIM
from sentinel.core.models import ScanType
from sentinel.core.scheduler import ScanScheduler, ScheduleFrequency


class ScheduleScanDialog(QDialog):
    """Modal dialog to manage ScanScheduler entries."""

    def __init__(self, scheduler: ScanScheduler, parent=None, on_changed=None):
        super().__init__(parent)
        self.scheduler = scheduler
        self.on_changed = on_changed
        self.custom_folder = ""

        self.setWindowTitle("Scheduled Scans")
        self.setMinimumSize(560, 480)

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(14)

        title = QLabel("Scheduled Scans")
        title.setStyleSheet(
            f"font-family: '{FONT_DISPLAY}'; font-size: 18px; font-weight: 700; color: {TEXT};"
        )
        root.addWidget(title)

        sub = QLabel("Configure recurring automatic scans using Sentinel's local scheduler.")
        sub.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        root.addWidget(sub)

        # Form card
        form_card = QFrame()
        form_card.setObjectName("statsCard")
        form_lay = QVBoxLayout(form_card)
        form_lay.setContentsMargins(16, 16, 16, 16)
        form_lay.setSpacing(10)

        row1 = QHBoxLayout()
        row1.setSpacing(10)

        type_col = QVBoxLayout()
        type_col.addWidget(QLabel("Scan Type"))
        self.type_combo = QComboBox()
        self.type_combo.addItem("Quick Scan", ScanType.QUICK)
        self.type_combo.addItem("Full Scan", ScanType.FULL)
        self.type_combo.addItem("Custom Folder", ScanType.CUSTOM)
        self.type_combo.currentIndexChanged.connect(self._on_type_changed)
        type_col.addWidget(self.type_combo)
        row1.addLayout(type_col, 1)

        freq_col = QVBoxLayout()
        freq_col.addWidget(QLabel("Frequency"))
        self.freq_combo = QComboBox()
        self.freq_combo.addItem("Daily", ScheduleFrequency.DAILY)
        self.freq_combo.addItem("Hourly", ScheduleFrequency.HOURLY)
        self.freq_combo.addItem("Weekly", ScheduleFrequency.WEEKLY)
        self.freq_combo.addItem("Monthly", ScheduleFrequency.MONTHLY)
        self.freq_combo.addItem("Once", ScheduleFrequency.ONCE)
        self.freq_combo.currentIndexChanged.connect(self._on_freq_changed)
        freq_col.addWidget(self.freq_combo)
        row1.addLayout(freq_col, 1)

        time_col = QVBoxLayout()
        time_col.addWidget(QLabel("Time"))
        self.time_edit = QTimeEdit(QTime(2, 0))
        self.time_edit.setDisplayFormat("HH:mm")
        time_col.addWidget(self.time_edit)
        row1.addLayout(time_col)

        form_lay.addLayout(row1)

        # Optional weekly/monthly/custom controls
        extra_row = QHBoxLayout()
        extra_row.setSpacing(10)

        self.day_combo = QComboBox()
        for idx, name in enumerate(
            ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
        ):
            self.day_combo.addItem(name, idx)
        self.day_combo.hide()
        extra_row.addWidget(self.day_combo)

        self.dom_spin = QSpinBox()
        self.dom_spin.setRange(1, 28)
        self.dom_spin.setPrefix("Day ")
        self.dom_spin.hide()
        extra_row.addWidget(self.dom_spin)

        self.folder_btn = QPushButton("Choose Folder…")
        self.folder_btn.setProperty("class", "secondaryBtn")
        self.folder_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.folder_btn.clicked.connect(self._pick_folder)
        self.folder_btn.hide()
        extra_row.addWidget(self.folder_btn)

        self.folder_lbl = QLabel("")
        self.folder_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 11px;")
        self.folder_lbl.hide()
        extra_row.addWidget(self.folder_lbl, 1)

        extra_row.addStretch()

        add_btn = QPushButton("Add Schedule")
        add_btn.setObjectName("scanBtn")
        add_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        add_btn.clicked.connect(self._add_schedule)
        extra_row.addWidget(add_btn)

        form_lay.addLayout(extra_row)
        root.addWidget(form_card)

        list_lbl = QLabel("Configured Schedules")
        list_lbl.setObjectName("sectionHead")
        root.addWidget(list_lbl)

        self.schedule_list = QListWidget()
        self.schedule_list.setObjectName("logList")
        self.schedule_list.setMinimumHeight(200)
        root.addWidget(self.schedule_list, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        close_btn = QPushButton("Close")
        close_btn.setProperty("class", "secondaryBtn")
        close_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        root.addLayout(btn_row)

        self._refresh_list()

    def _on_type_changed(self):
        is_custom = self.type_combo.currentData() == ScanType.CUSTOM
        self.folder_btn.setVisible(is_custom)
        self.folder_lbl.setVisible(is_custom)

    def _on_freq_changed(self):
        freq = self.freq_combo.currentData()
        self.day_combo.setVisible(freq == ScheduleFrequency.WEEKLY)
        self.dom_spin.setVisible(freq == ScheduleFrequency.MONTHLY)
        self.time_edit.setEnabled(freq != ScheduleFrequency.HOURLY)

    def _pick_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder for Scheduled Scan")
        if folder:
            self.custom_folder = folder
            self.folder_lbl.setText(folder)

    def _add_schedule(self):
        scan_type = self.type_combo.currentData()
        freq = self.freq_combo.currentData()
        if scan_type == ScanType.CUSTOM and not self.custom_folder:
            QMessageBox.warning(self, "Folder Required", "Please choose a folder for the custom scheduled scan.")
            return

        time_str = self.time_edit.time().toString("HH:mm")
        day_of_week = self.day_combo.currentData() if freq == ScheduleFrequency.WEEKLY else None
        day_of_month = self.dom_spin.value() if freq == ScheduleFrequency.MONTHLY else None

        self.scheduler.add_schedule(
            scan_type=scan_type,
            frequency=freq,
            custom_path=self.custom_folder if scan_type == ScanType.CUSTOM else None,
            scheduled_time=time_str,
            day_of_week=day_of_week,
            day_of_month=day_of_month,
        )
        self._refresh_list()
        if self.on_changed:
            self.on_changed()

    def _refresh_list(self):
        self.schedule_list.clear()
        schedules = self.scheduler.get_all_schedules()
        if not schedules:
            item = QListWidgetItem("No scheduled scans configured.")
            self.schedule_list.addItem(item)
            return

        for sched in schedules:
            item = QListWidgetItem()
            row_w = QWidget()
            lay = QHBoxLayout(row_w)
            lay.setContentsMargins(10, 8, 10, 8)
            lay.setSpacing(10)

            info_col = QVBoxLayout()
            target = f" ({sched.custom_path})" if sched.custom_path else ""
            title = QLabel(
                f"{sched.scan_type.value.capitalize()} Scan{target} — {sched.frequency.value.capitalize()}"
            )
            title.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")

            next_run = sched.next_run.strftime("%Y-%m-%d %H:%M") if sched.next_run else "Disabled"
            meta = QLabel(
                f"Time: {sched.scheduled_time} | Next run: {next_run} | "
                f"{'Enabled' if sched.enabled else 'Paused'}"
            )
            meta.setStyleSheet(f"color: {TEXT_DIM}; font-family: '{FONT_MONO}'; font-size: 11px;")
            info_col.addWidget(title)
            info_col.addWidget(meta)
            lay.addLayout(info_col, 1)

            toggle_btn = QPushButton("Pause" if sched.enabled else "Enable")
            toggle_btn.setProperty("class", "actionBtn")
            toggle_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            toggle_btn.clicked.connect(
                lambda _, sid=sched.scan_id, en=sched.enabled: self._toggle_schedule(sid, not en)
            )
            lay.addWidget(toggle_btn)

            del_btn = QPushButton("Delete")
            del_btn.setProperty("class", "actionBtn")
            del_btn.setStyleSheet(f"color: {CORAL};")
            del_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            del_btn.clicked.connect(lambda _, sid=sched.scan_id: self._delete_schedule(sid))
            lay.addWidget(del_btn)

            item.setSizeHint(row_w.sizeHint())
            self.schedule_list.addItem(item)
            self.schedule_list.setItemWidget(item, row_w)

    def _toggle_schedule(self, scan_id: str, enable: bool):
        if enable:
            self.scheduler.enable_schedule(scan_id)
        else:
            self.scheduler.disable_schedule(scan_id)
        self._refresh_list()
        if self.on_changed:
            self.on_changed()

    def _delete_schedule(self, scan_id: str):
        self.scheduler.remove_schedule(scan_id)
        self._refresh_list()
        if self.on_changed:
            self.on_changed()
