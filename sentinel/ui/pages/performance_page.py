"""Performance page - real system health, junk cleanup, startup apps, and optimization tools."""

from __future__ import annotations

from pathlib import Path

import psutil
from PyQt6.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import AMBER, BLUE, CORAL, FONT_DISPLAY, FONT_MONO, MINT, MINT_DIM, TEXT, TEXT_DIM, TEXT_FAINT
from sentinel.core.performance import PerformanceMonitor
from sentinel.core.signature_db import SignatureDatabase
from sentinel.ui.widgets.common import make_icon_label


def _clear_layout(lay):
    while lay.count():
        item = lay.takeAt(0)
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()


class _JunkScanWorker(QThread):
    scan_ready = pyqtSignal(list, bool)

    def __init__(self, monitor: PerformanceMonitor, prompt_clean: bool = False, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.prompt_clean = prompt_clean

    def run(self):
        try:
            categories = self.monitor.scan_junk_files()
        except Exception:
            categories = []
        self.scan_ready.emit(categories, self.prompt_clean)


class PerformancePage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.performance_monitor = PerformanceMonitor()
        self.junk_categories = []
        self.selected_categories: set[str] = set()
        self.startup_programs = []
        self._junk_worker: _JunkScanWorker | None = None

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self._on_timer_tick)
        self.refresh_timer.start(5000)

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
        content_layout.addLayout(
            self._section_head("System health", "Refresh", self._refresh_system_health)
        )
        content_layout.addSpacing(14)
        self.health_card = self._build_health_card()
        content_layout.addWidget(self.health_card)
        content_layout.addSpacing(30)
        content_layout.addLayout(
            self._section_head("Junk files", "Scan now", self._scan_junk_files)
        )
        content_layout.addSpacing(14)
        self.junk_container = self._build_junk_files()
        content_layout.addWidget(self.junk_container)
        content_layout.addSpacing(30)
        content_layout.addLayout(
            self._section_head("Startup programs", "Refresh", self._refresh_startup_programs)
        )
        content_layout.addSpacing(14)
        self.startup_container = self._build_startup_programs_container()
        content_layout.addWidget(self.startup_container)
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("System optimization", ""))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_optimization_tools())
        content_layout.addStretch()

        layout.addWidget(scroll)

        self._load_initial_data()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Performance")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()
        return row

    def _load_initial_data(self):
        self._refresh_system_health()
        self._load_startup_programs()

    def _on_timer_tick(self):
        if self.isVisible():
            self._refresh_system_health()

    def refresh_data(self):
        self._refresh_system_health()

    def _refresh_system_health(self):
        health = self.performance_monitor.get_system_health()
        self._update_health_card(health)
        self.main_window.db.add_performance_record(
            health.cpu_percent,
            health.memory_percent,
            health.disk_percent,
            health.health_status,
        )

    def _update_health_card(self, health):
        health_badge = self.health_card.findChild(QLabel, "healthBadge")
        if health_badge:
            health_badge.setText(health.health_status)
            badge_color = MINT if health.health_status == "Good" else (AMBER if health.health_status == "Fair" else CORAL)
            health_badge.setStyleSheet(
                f"background-color: {badge_color}33; color: {badge_color};"
                " border-radius: 12px; padding: 6px 14px; font-weight: 600; font-size: 12px;"
            )

        desc = self.health_card.findChild(QLabel, "healthDesc")
        if desc:
            if health.health_status == "Good":
                desc.setText("System resources are within healthy operating thresholds.")
            elif health.health_status == "Fair":
                desc.setText("Moderate resource pressure detected. Inspect top processes or clean caches.")
            else:
                desc.setText("High CPU, memory, or disk usage detected. Immediate cleanup recommended.")

        cpu_stat = self.health_card.findChild(QWidget, "cpuStat")
        if cpu_stat:
            val_lbl = cpu_stat.findChild(QLabel)
            if val_lbl:
                color = CORAL if health.cpu_percent > 80 else (AMBER if health.cpu_percent > 60 else MINT)
                val_lbl.setText(f"{health.cpu_percent:.0f}%")
                val_lbl.setStyleSheet(
                    f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};"
                )

        memory_stat = self.health_card.findChild(QWidget, "memoryStat")
        if memory_stat:
            val_lbl = memory_stat.findChild(QLabel)
            if val_lbl:
                color = CORAL if health.memory_percent > 85 else (AMBER if health.memory_percent > 70 else MINT)
                val_lbl.setText(f"{health.memory_used_gb:.1f} GB / {health.memory_total_gb:.0f} GB")
                val_lbl.setStyleSheet(
                    f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};"
                )

        disk_stat = self.health_card.findChild(QWidget, "diskStat")
        if disk_stat:
            val_lbl = disk_stat.findChild(QLabel)
            if val_lbl:
                color = CORAL if health.disk_percent > 90 else (AMBER if health.disk_percent > 75 else MINT)
                val_lbl.setText(f"{health.disk_percent:.0f}%")
                val_lbl.setStyleSheet(
                    f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};"
                )

    def _section_head(self, title, link_text, on_click=None):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        if link_text:
            link = QLabel(link_text)
            link.setObjectName("sectionLink")
            link.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            if on_click:
                link.mousePressEvent = lambda _e: on_click()
            row.addWidget(link)
        return row

    def _build_health_card(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(14)

        header = QHBoxLayout()
        header.setSpacing(12)
        icon = make_icon_label("behavior_shield", MINT_DIM, MINT, size=46, glyph_size=30)
        title = QLabel("System Health")
        title.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};"
        )

        health_score = QLabel("Good")
        health_score.setObjectName("healthBadge")
        header.addWidget(icon)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(health_score)

        desc = QLabel("Reading live CPU, memory, and disk usage...")
        desc.setObjectName("healthDesc")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        desc.setWordWrap(True)

        stats_row = QHBoxLayout()
        stats_row.setSpacing(32)
        stats_row.addWidget(self._build_stat("CPU usage", "0%", MINT, "cpuStat"))
        stats_row.addWidget(self._build_stat("Memory usage", "0 GB / 0 GB", MINT, "memoryStat"))
        stats_row.addWidget(self._build_stat("Disk usage", "0%", AMBER, "diskStat"))
        stats_row.addStretch()

        card_layout.addLayout(header)
        card_layout.addWidget(desc)
        card_layout.addSpacing(8)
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
        val_lbl.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};"
        )
        lbl_lbl = QLabel(label)
        lbl_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")

        layout.addWidget(val_lbl)
        layout.addWidget(lbl_lbl)
        return widget

    def _build_junk_files(self):
        container = QFrame()
        container.setObjectName("statsCard")
        container.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)

        header = QHBoxLayout()
        header.setSpacing(12)
        icon = make_icon_label("folder", "rgba(255,178,56,34)", AMBER, size=44, glyph_size=28)

        title_layout = QVBoxLayout()
        title = QLabel("Junk Files")
        title.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-weight: 600; font-size: 15px; color: {TEXT};"
        )
        desc = QLabel("Click Scan to analyze temporary and cache files")
        desc.setObjectName("junkDesc")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")

        title_layout.addWidget(title)
        title_layout.addWidget(desc)

        scan_btn = QPushButton("Scan")
        scan_btn.setObjectName("junkScanBtn")
        scan_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        scan_btn.clicked.connect(lambda: self._scan_junk_files())
        self.junk_scan_btn = scan_btn
        scan_btn.setStyleSheet(
            f"background-color: {MINT}; color: #062017; border: none; border-radius: 8px;"
            " padding: 10px 20px; font-weight: 600; font-size: 13px;"
        )

        header.addWidget(icon)
        header.addLayout(title_layout)
        header.addStretch()
        header.addWidget(scan_btn)

        # Header placed cleanly at the top
        layout.addLayout(header)

        self.junk_categories_layout = QVBoxLayout()
        self.junk_categories_layout.setSpacing(8)
        layout.addLayout(self.junk_categories_layout)

        self.clean_btn = QPushButton("Clean Selected (0 B)")
        self.clean_btn.setObjectName("cleanAllBtn")
        self.clean_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.clean_btn.clicked.connect(self._clean_selected_junk)
        self.clean_btn.setEnabled(False)
        self.clean_btn.setStyleSheet(
            f"QPushButton {{ background-color: {CORAL}; color: white; border: none; border-radius: 8px;"
            " padding: 12px; font-weight: 600; font-size: 14px; }"
            f"QPushButton:disabled {{ background-color: {TEXT_FAINT}; color: {TEXT_DIM}; }}"
        )
        layout.addWidget(self.clean_btn)

        return container

    def _scan_junk_files(self, prompt_clean: bool = False):
        if self._junk_worker is not None and self._junk_worker.isRunning():
            return
        if hasattr(self, "junk_scan_btn"):
            self.junk_scan_btn.setEnabled(False)
            self.junk_scan_btn.setText("Scanning...")
        desc = self.junk_container.findChild(QLabel, "junkDesc")
        if desc:
            desc.setText("Scanning temporary and cache directories...")

        worker = _JunkScanWorker(self.performance_monitor, prompt_clean=prompt_clean)
        worker.scan_ready.connect(self._on_junk_scan_finished, Qt.ConnectionType.QueuedConnection)
        worker.finished.connect(self._on_junk_worker_finished, Qt.ConnectionType.QueuedConnection)
        self._junk_worker = worker
        worker.start()

    def _on_junk_worker_finished(self):
        worker = self._junk_worker
        sender = self.sender()
        target = sender if sender is not None else worker
        if target is not None:
            try:
                target.wait(1000)
                target.deleteLater()
            except RuntimeError:
                pass
        if target is worker or worker is None:
            self._junk_worker = None

    def shutdown_workers(self, timeout_ms: int = 2000):
        if hasattr(self, "refresh_timer") and self.refresh_timer.isActive():
            self.refresh_timer.stop()
        worker = self._junk_worker
        self._junk_worker = None
        if worker is not None:
            try:
                worker.scan_ready.disconnect()
            except (TypeError, RuntimeError):
                pass
            try:
                worker.finished.disconnect()
            except (TypeError, RuntimeError):
                pass
            try:
                if worker.isRunning():
                    worker.wait(timeout_ms)
                worker.deleteLater()
            except RuntimeError:
                pass

    def _on_junk_scan_finished(self, categories: list, prompt_clean: bool):
        if hasattr(self, "junk_scan_btn"):
            self.junk_scan_btn.setEnabled(True)
            self.junk_scan_btn.setText("Scan")

        _clear_layout(self.junk_categories_layout)
        self.selected_categories.clear()
        self.junk_categories = categories

        total_size = 0
        for category in self.junk_categories:
            total_size += category.size_bytes
            self.selected_categories.add(category.name)
            cat_item = self._build_junk_category(category)
            self.junk_categories_layout.addWidget(cat_item)

        self._update_clean_button(total_size)

        desc = self.junk_container.findChild(QLabel, "junkDesc")
        if desc:
            if total_size > 0:
                desc.setText(
                    f"{self.performance_monitor.format_size(total_size)} across "
                    f"{len(self.junk_categories)} categories can be cleaned"
                )
            else:
                desc.setText("No cleanable temporary or cache files found.")

        if prompt_clean:
            if not self.junk_categories:
                QMessageBox.information(self, "Clean Temp & Caches", "No junk or cache files found.")
                return
            reply = QMessageBox.question(
                self,
                "Clean Temp & Caches",
                f"Found {self.performance_monitor.format_size(total_size)} across "
                f"{len(self.junk_categories)} categories. Clean now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply == QMessageBox.StandardButton.Yes:
                cleaned = self.performance_monitor.clean_junk_files(self.junk_categories)
                self.main_window.logger.log("OK", f"Cache cleanup removed {cleaned} file(s)")
                self._scan_junk_files()

    def _update_clean_button(self, total_size):
        if total_size > 0:
            self.clean_btn.setText(f"Clean Selected ({self.performance_monitor.format_size(total_size)})")
            self.clean_btn.setEnabled(True)
        else:
            self.clean_btn.setText("Clean Selected (0 B)")
            self.clean_btn.setEnabled(False)

    def _build_junk_category(self, category):
        item = QFrame()
        item.setObjectName("junkCategory")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(12)

        checkbox = QCheckBox()
        checkbox.setChecked(True)
        checkbox.stateChanged.connect(
            lambda state, cat=category: self._on_category_selected(cat, state)
        )

        cat_lbl = QLabel(f"{category.name} ({category.file_count} files)")
        cat_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px;")

        size_lbl = QLabel(self.performance_monitor.format_size(category.size_bytes))
        size_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-family: '{FONT_MONO}'; font-size: 12px;")

        layout.addWidget(checkbox)
        layout.addWidget(cat_lbl, 1)
        layout.addWidget(size_lbl)
        return item

    def _on_category_selected(self, category, state):
        if Qt.CheckState(state) == Qt.CheckState.Checked:
            self.selected_categories.add(category.name)
        else:
            self.selected_categories.discard(category.name)

        selected_size = sum(
            cat.size_bytes for cat in self.junk_categories if cat.name in self.selected_categories
        )
        self._update_clean_button(selected_size)

    def _clean_selected_junk(self):
        categories_to_clean = [
            cat for cat in self.junk_categories if cat.name in self.selected_categories
        ]
        if categories_to_clean:
            cleaned_count = self.performance_monitor.clean_junk_files(categories_to_clean)
            self.main_window.logger.log("OK", f"Cleaned {cleaned_count} temporary/cache file(s)")
            self._scan_junk_files()

    def _build_startup_programs_container(self):
        container = QFrame()
        container.setObjectName("statsCard")
        container.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(8)
        return container

    def _refresh_startup_programs(self):
        self.performance_monitor._startup_programs = None
        self._load_startup_programs()

    def _load_startup_programs(self):
        layout = self.startup_container.layout()
        _clear_layout(layout)

        self.startup_programs = self.performance_monitor.get_startup_programs()
        if not self.startup_programs:
            empty = QLabel("No user startup entries detected on this system.")
            empty.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12.5px; padding: 8px;")
            layout.addWidget(empty)
            return

        for program in self.startup_programs:
            layout.addWidget(self._build_startup_item(program))

    def _build_startup_item(self, program):
        item = QFrame()
        item.setObjectName("startupItem")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(12)

        name_lbl = QLabel(program.name)
        name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")

        status_lbl = QLabel("Enabled" if program.enabled else "Disabled")
        status_color = MINT if program.enabled else TEXT_FAINT
        status_lbl.setStyleSheet(f"color: {status_color}; font-size: 12px;")

        impact_lbl = QLabel(f"{program.impact.capitalize()} impact")
        impact_color = CORAL if program.impact == "high" else (AMBER if program.impact == "medium" else MINT)
        impact_lbl.setStyleSheet(f"color: {impact_color}; font-size: 11px;")

        toggle = QPushButton("Disable" if program.enabled else "Enable")
        toggle.setProperty("class", "actionBtn")
        toggle.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        toggle.clicked.connect(lambda _c, prog=program: self._toggle_startup_program(prog))

        layout.addWidget(name_lbl, 1)
        layout.addWidget(status_lbl)
        layout.addWidget(impact_lbl)
        layout.addWidget(toggle)
        return item

    def _toggle_startup_program(self, program):
        new_state = not program.enabled
        success = self.performance_monitor.toggle_startup_program(program.name, new_state)
        if success:
            program.enabled = new_state
            self._load_startup_programs()
        else:
            QMessageBox.information(
                self,
                "Startup Entry",
                f"Could not modify startup state for '{program.name}' (may require elevated permissions).",
            )

    def _build_optimization_tools(self):
        container = QFrame()
        container.setObjectName("statsCard")
        container.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        tools = [
            (
                "Clean Temp & Caches",
                "Scan and purge temporary files, thumbnails, and browser cache directories",
                ("close_x", "rgba(255,82,102,34)", CORAL),
                self._tool_clean_caches,
            ),
            (
                "Compact Databases",
                "Run SQLite VACUUM on Sentinel activity and virus signature databases",
                ("refresh_sync", MINT_DIM, MINT),
                self._tool_compact_databases,
            ),
            (
                "Process & Memory Inspector",
                "Inspect live running processes sorted by memory consumption",
                ("behavior_shield", "rgba(76,141,255,34)", BLUE),
                self._tool_process_inspector,
            ),
            (
                "Refresh Startup & Telemetry",
                "Re-scan startup entries and refresh system health metrics",
                ("settings_gear", "rgba(255,178,56,34)", AMBER),
                self._tool_refresh_all,
            ),
        ]

        for name, desc, icon_spec, handler in tools:
            layout.addWidget(self._build_tool_item(name, desc, icon_spec, handler))

        return container

    def _build_tool_item(self, name, desc, icon_spec, handler):
        item = QFrame()
        item.setObjectName("toolItem")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(12)

        icon_name, bg_col, fg_col = icon_spec
        icon_lbl = make_icon_label(icon_name, bg_col, fg_col, size=40, glyph_size=26)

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
        run_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        run_btn.setStyleSheet(
            f"background-color: {MINT}; color: #062017; border: none; border-radius: 6px;"
            " padding: 8px 16px; font-weight: 600; font-size: 12px;"
        )
        run_btn.clicked.connect(handler)

        layout.addWidget(icon_lbl)
        layout.addLayout(text_layout, 1)
        layout.addWidget(run_btn)
        return item

    def _tool_clean_caches(self):
        self._scan_junk_files(prompt_clean=True)

    def _tool_compact_databases(self):
        sig_db = SignatureDatabase()
        before = 0
        for p in (Path(self.main_window.db.path), Path(sig_db.db_path)):
            if p.exists():
                before += p.stat().st_size

        self.main_window.db.vacuum()
        sig_db.vacuum()

        after = 0
        for p in (Path(self.main_window.db.path), Path(sig_db.db_path)):
            if p.exists():
                after += p.stat().st_size

        self.main_window.logger.log("INFO", "Compacted Sentinel SQLite databases")
        QMessageBox.information(
            self,
            "Databases Compacted",
            f"SQLite databases compacted.\nBefore: {self.performance_monitor.format_size(before)}\n"
            f"After: {self.performance_monitor.format_size(after)}",
        )

    def _tool_process_inspector(self):
        dlg = QDialog(self)
        dlg.setWindowTitle("Process & Memory Inspector")
        dlg.setMinimumSize(620, 420)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        mem = psutil.virtual_memory()
        summary = QLabel(
            f"Memory in use: {mem.used / (1024**3):.2f} GB / {mem.total / (1024**3):.2f} GB ({mem.percent:.1f}%)"
        )
        summary.setStyleSheet(f"color: {TEXT}; font-weight: 600;")
        lay.addWidget(summary)

        table = QTableWidget()
        table.setColumnCount(4)
        table.setHorizontalHeaderLabels(["PID", "Process", "Memory (MB)", "CPU %"])
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setStretchLastSection(True)

        procs = []
        for proc in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent"]):
            try:
                info = proc.info
                rss_mb = (info["memory_info"].rss / (1024 * 1024)) if info.get("memory_info") else 0.0
                procs.append((rss_mb, info.get("pid", 0), info.get("name") or "unknown", info.get("cpu_percent") or 0.0))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        procs.sort(reverse=True)
        for rss_mb, pid, name, cpu_pct in procs[:25]:
            row = table.rowCount()
            table.insertRow(row)
            table.setItem(row, 0, QTableWidgetItem(str(pid)))
            table.setItem(row, 1, QTableWidgetItem(name))
            table.setItem(row, 2, QTableWidgetItem(f"{rss_mb:.1f}"))
            table.setItem(row, 3, QTableWidgetItem(f"{cpu_pct:.1f}%"))

        lay.addWidget(table, 1)

        close_btn = QPushButton("Close")
        close_btn.setObjectName("scanBtn")
        close_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        close_btn.clicked.connect(dlg.accept)
        lay.addWidget(close_btn, alignment=Qt.AlignmentFlag.AlignRight)
        dlg.exec()

    def _tool_refresh_all(self):
        self._refresh_system_health()
        self._refresh_startup_programs()
        QMessageBox.information(
            self, "Refreshed", "System health telemetry and startup items refreshed."
        )
