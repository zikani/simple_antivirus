"""Privacy page - dynamic security posture score, local preferences, and real trace cleanup."""

from __future__ import annotations

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import AMBER, BLUE, CORAL, FONT_DISPLAY, FONT_MONO, MINT, MINT_DIM, TEXT, TEXT_DIM
from sentinel.core.performance import PerformanceMonitor
from sentinel.core.signature_db import SignatureDatabase
from sentinel.ui.widgets.common import make_icon_label
from sentinel.ui.widgets.toggle_switch import ToggleSwitch


def _clear_layout(lay):
    while lay.count():
        item = lay.takeAt(0)
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()


class _TraceScanWorker(QThread):
    traces_ready = pyqtSignal(dict)

    def __init__(self, monitor: PerformanceMonitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor

    def run(self):
        try:
            categories = {
                "browser_cache": self.monitor._scan_browser_cache(),
                "temp_files": self.monitor._scan_temp_files(),
                "app_cache": self.monitor._scan_application_cache(),
            }
        except Exception:
            categories = {
                "browser_cache": None,
                "temp_files": None,
                "app_cache": None,
            }
        self.traces_ready.emit(categories)


class PrivacyPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.performance_monitor = PerformanceMonitor()
        self.sig_db = SignatureDatabase()
        self._trace_categories = {}
        self._cleanup_checks: dict[str, QCheckBox] = {}
        self._cleanup_size_labels: dict[str, QLabel] = {}
        self.pref_toggles: dict[str, ToggleSwitch] = {}
        self._trace_worker: _TraceScanWorker | None = None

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
        content_layout.addLayout(self._section_head("Security & privacy posture"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_privacy_score())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Local privacy preferences"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_privacy_controls())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Secure cleanup"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_secure_cleanup())
        content_layout.addStretch()

        layout.addWidget(scroll)
        self._recalculate_score()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Privacy & Hardening")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()

        refresh_btn = QPushButton("Recalculate")
        refresh_btn.setProperty("class", "secondaryBtn")
        refresh_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        refresh_btn.clicked.connect(self.refresh_data)
        row.addWidget(refresh_btn)
        return row

    def _section_head(self, title):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        return row

    def _build_privacy_score(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(14)

        header = QHBoxLayout()
        header.setSpacing(12)
        icon = make_icon_label("privacy_lock", MINT_DIM, MINT, size=46, glyph_size=30)
        title = QLabel("Local Privacy & Hardening Score")
        title.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};"
        )

        self.score_badge = QLabel("0/100")
        self.score_badge.setObjectName("scoreBadge")

        header.addWidget(icon)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(self.score_badge)

        self.score_desc = QLabel("")
        self.score_desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        self.score_desc.setWordWrap(True)

        self.score_bar = QProgressBar()
        self.score_bar.setObjectName("scanBar")
        self.score_bar.setTextVisible(False)
        self.score_bar.setFixedHeight(8)
        self.score_bar.setRange(0, 100)

        self.rec_layout = QVBoxLayout()
        self.rec_layout.setSpacing(6)

        card_layout.addLayout(header)
        card_layout.addWidget(self.score_desc)
        card_layout.addWidget(self.score_bar)
        card_layout.addLayout(self.rec_layout)

        return card

    def _build_privacy_controls(self):
        container = QFrame()
        container.setObjectName("statsCard")
        container.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        controls = [
            (
                "local_diagnostics",
                "Local debug diagnostics",
                "Keep local diagnostics off unless troubleshooting detections (off improves privacy)",
            ),
            (
                "auto_quarantine",
                "Auto-quarantine threats",
                "Immediately isolate detected threats away from user folders",
            ),
            (
                "scan_cache_enabled",
                "Local clean-file scan cache",
                "Store clean file mtime/size cache strictly in local process memory",
            ),
            (
                "notifications",
                "System tray threat notifications",
                "Show local desktop notifications when real-time monitoring blocks a file",
            ),
        ]

        for key, name, desc in controls:
            item = QFrame()
            row = QHBoxLayout(item)
            row.setContentsMargins(12, 10, 12, 10)
            row.setSpacing(12)

            text_col = QVBoxLayout()
            text_col.setSpacing(3)
            name_lbl = QLabel(name)
            name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")
            desc_lbl = QLabel(desc)
            desc_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
            desc_lbl.setWordWrap(True)
            text_col.addWidget(name_lbl)
            text_col.addWidget(desc_lbl)

            toggle = ToggleSwitch(checked=bool(getattr(self.main_window.settings, key)))
            toggle.toggled.connect(lambda c, k=key: self._on_pref_toggled(k, c))
            self.pref_toggles[key] = toggle

            row.addLayout(text_col, 1)
            row.addWidget(toggle)
            layout.addWidget(item)

        return container

    def _on_pref_toggled(self, key: str, checked: bool):
        setattr(self.main_window.settings, key, checked)
        self.main_window.logger.log("INFO", f"Updated privacy setting '{key}' to {checked}")
        self._recalculate_score()

    def _build_secure_cleanup(self):
        container = QFrame()
        container.setObjectName("statsCard")
        container.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        options = [
            ("browser_cache", "Browser Cache", "Local Chrome, Chromium, Edge & Firefox cache directories", ("web_shield", "rgba(76,141,255,34)", BLUE)),
            ("temp_files", "Temporary Files", "Local user and system temporary files", ("folder", "rgba(255,178,56,34)", AMBER)),
            ("app_cache", "Application Cache", "User thumbnail, pip, and pytest cache directories", ("behavior_shield", MINT_DIM, MINT)),
            ("activity_logs", "Sentinel Activity Log", "Clear locally stored Sentinel SQLite activity history", ("info", "rgba(255,82,102,34)", CORAL)),
        ]

        for key, name, desc, icon_spec in options:
            item = QFrame()
            row = QHBoxLayout(item)
            row.setContentsMargins(12, 10, 12, 10)
            row.setSpacing(12)

            cb = QCheckBox()
            cb.setChecked(key != "activity_logs")
            self._cleanup_checks[key] = cb

            icon_name, bg_col, fg_col = icon_spec
            icon_lbl = make_icon_label(icon_name, bg_col, fg_col, size=40, glyph_size=26)

            text_col = QVBoxLayout()
            text_col.setSpacing(3)
            name_lbl = QLabel(name)
            name_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")
            desc_lbl = QLabel(desc)
            desc_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
            text_col.addWidget(name_lbl)
            text_col.addWidget(desc_lbl)

            size_lbl = QLabel("Not scanned")
            size_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-family: '{FONT_MONO}'; font-size: 11.5px;")
            self._cleanup_size_labels[key] = size_lbl

            row.addWidget(cb)
            row.addWidget(icon_lbl)
            row.addLayout(text_col, 1)
            row.addWidget(size_lbl)
            layout.addWidget(item)

        btn_row = QHBoxLayout()
        scan_btn = QPushButton("Scan Local Traces")
        scan_btn.setProperty("class", "secondaryBtn")
        scan_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        scan_btn.clicked.connect(self._scan_traces)

        clean_btn = QPushButton("Secure Cleanup")
        clean_btn.setObjectName("secureCleanBtn")
        clean_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        clean_btn.setStyleSheet(
            f"background-color: {CORAL}; color: white; border: none; border-radius: 8px;"
            " padding: 11px 22px; font-weight: 600; font-size: 13.5px;"
        )
        clean_btn.clicked.connect(self._run_cleanup)

        btn_row.addWidget(scan_btn)
        btn_row.addStretch()
        btn_row.addWidget(clean_btn)
        layout.addLayout(btn_row)

        return container

    def refresh_data(self):
        for key, toggle in self.pref_toggles.items():
            toggle.blockSignals(True)
            toggle.setChecked(bool(getattr(self.main_window.settings, key)))
            toggle.blockSignals(False)
        self._recalculate_score()
        self._scan_traces()

    def _recalculate_score(self):
        score = 0
        recommendations = []

        if self.main_window.modules.get_module_state("file_shield"):
            score += 25
        else:
            recommendations.append("Enable File System Shield for real-time file monitoring.")

        if self.main_window.settings.auto_quarantine:
            score += 20
        else:
            recommendations.append("Enable Auto-quarantine so detected threats are isolated automatically.")

        if not self.main_window.settings.local_diagnostics:
            score += 15
        else:
            recommendations.append("Disable local debug diagnostics when not troubleshooting.")

        if self.main_window.settings.scan_cache_enabled:
            score += 10
        else:
            recommendations.append("Enable local clean-file scan cache for faster repeat scans.")

        if self.main_window.quarantine.get_count() == 0:
            score += 15
        else:
            recommendations.append("Review or permanently delete isolated items in Quarantine.")

        sig_summary = self.sig_db.get_summary()
        if sig_summary["total"] > 0:
            score += 15
        else:
            recommendations.append("Reload virus definitions in Settings.")

        color = MINT if score >= 80 else (AMBER if score >= 50 else CORAL)
        label = "Strong" if score >= 80 else ("Moderate" if score >= 50 else "Needs Attention")

        self.score_badge.setText(f"{score}/100 • {label}")
        self.score_badge.setStyleSheet(
            f"background-color: {color}33; color: {color}; border-radius: 12px;"
            " padding: 6px 14px; font-weight: 600; font-size: 12px;"
        )
        self.score_bar.setValue(score)
        self.score_desc.setText(
            "Computed dynamically from active protection modules, quarantine state, "
            "definitions, and local privacy settings."
        )

        _clear_layout(self.rec_layout)
        if not recommendations:
            ok_lbl = QLabel("✓ All recommended local privacy and hardening checks are satisfied.")
            ok_lbl.setStyleSheet(f"color: {MINT}; font-size: 12px;")
            self.rec_layout.addWidget(ok_lbl)
        else:
            for rec in recommendations:
                row_w = QWidget()
                rlay = QHBoxLayout(row_w)
                rlay.setContentsMargins(0, 0, 0, 0)
                rlay.setSpacing(8)
                arrow = QLabel("→")
                arrow.setStyleSheet(f"color: {AMBER}; font-size: 13px;")
                txt = QLabel(rec)
                txt.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
                rlay.addWidget(arrow)
                rlay.addWidget(txt, 1)
                self.rec_layout.addWidget(row_w)

    def _scan_traces(self):
        log_count = len(self.main_window.logger.get_recent_logs(500))
        self._cleanup_size_labels["activity_logs"].setText(f"{log_count} log entries")

        if self._trace_worker is not None and self._trace_worker.isRunning():
            return
        for key in ("browser_cache", "temp_files", "app_cache"):
            self._cleanup_size_labels[key].setText("Scanning...")

        worker = _TraceScanWorker(self.performance_monitor)
        worker.traces_ready.connect(self._on_traces_scanned, Qt.ConnectionType.QueuedConnection)
        worker.finished.connect(self._on_trace_worker_finished, Qt.ConnectionType.QueuedConnection)
        self._trace_worker = worker
        worker.start()

    def _on_traces_scanned(self, categories: dict):
        self._trace_categories = categories
        for key, cat in self._trace_categories.items():
            lbl = self._cleanup_size_labels[key]
            if cat and cat.size_bytes > 0:
                lbl.setText(
                    f"{self.performance_monitor.format_size(cat.size_bytes)} ({cat.file_count} files)"
                )
            else:
                lbl.setText("0 B (clean)")

    def _on_trace_worker_finished(self):
        worker = self._trace_worker
        sender = self.sender()
        target = sender if sender is not None else worker
        if target is not None:
            try:
                target.wait(1000)
                target.deleteLater()
            except RuntimeError:
                pass
        if target is worker or worker is None:
            self._trace_worker = None

    def shutdown_workers(self, timeout_ms: int = 2000):
        worker = self._trace_worker
        self._trace_worker = None
        if worker is not None:
            try:
                worker.traces_ready.disconnect()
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

    def _run_cleanup(self):
        categories_to_clean = []
        for key in ("browser_cache", "temp_files", "app_cache"):
            if self._cleanup_checks[key].isChecked() and self._trace_categories.get(key):
                categories_to_clean.append(self._trace_categories[key])

        cleaned_files = 0
        if categories_to_clean:
            cleaned_files = self.performance_monitor.clean_junk_files(categories_to_clean)

        logs_cleared = False
        if self._cleanup_checks["activity_logs"].isChecked():
            self.main_window.db.clear_logs()
            logs_cleared = True
            status_page = self.main_window.pages.get("status")
            if status_page and hasattr(status_page, "_refresh_log"):
                status_page._refresh_log()

        if cleaned_files > 0:
            self.main_window.logger.log("OK", f"Secure cleanup removed {cleaned_files} local trace file(s)")

        self._scan_traces()
        self._recalculate_score()

        QMessageBox.information(
            self,
            "Secure Cleanup Complete",
            f"Removed {cleaned_files} trace file(s)."
            + ("\nCleared local Sentinel activity logs." if logs_cleared else ""),
        )
