"""Status page - main dashboard with scan controls and activity log."""

from __future__ import annotations

from PyQt6.QtCore import Qt, QSize, pyqtSignal
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sentinel.core import ScanEngine, ScanType, ThreatItem
from sentinel.core.constants import (
    AMBER,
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
from sentinel.core.models import LogEntry
from sentinel.core.signature_db import SignatureDatabase
from sentinel.engine.integrations.capability_registry import CapabilityRegistry
from sentinel.engine.integrations.protection_health import (
    UnifiedProtectionStatus,
    aggregate_protection_health,
)
from sentinel.engine.integrations.windows_security_center import (
    RegistrationState,
    WindowsProtectionStatus,
)
from sentinel.ui.widgets.common import (
    LogRow,
    ModuleCard,
    QuickCard,
    hline,
    make_calendar_icon,
)
from sentinel.ui.icons import get_icon
from sentinel.ui.widgets.schedule_dialog import ScheduleScanDialog
from sentinel.ui.widgets.status_ring import StatusRing


class _ElidingLabel(QLabel):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._full_text = ""

    def setText(self, text):
        self._full_text = str(text)
        self._apply_elide()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._apply_elide()

    def minimumSizeHint(self):
        return QSize(0, super().minimumSizeHint().height())

    def _apply_elide(self):
        if not self._full_text:
            QLabel.setText(self, "")
            return
        available = max(0, self.width() - 4)
        elided = self.fontMetrics().elidedText(
            self._full_text, Qt.TextElideMode.ElideRight, available
        )
        if elided != self.text():
            QLabel.setText(self, elided)


class StatusPage(QWidget):
    log_received = pyqtSignal(object)

    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.scanning = False
        self.scan_engine = None
        self.sig_db = SignatureDatabase()
        self._windows_status: WindowsProtectionStatus | None = None
        self._unified_status: UnifiedProtectionStatus | None = None

        self.log_received.connect(self._on_log_added_ui, Qt.ConnectionType.QueuedConnection)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        scroll.setWidget(content)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(28, 20, 28, 32)
        content_layout.setSpacing(0)

        content_layout.addLayout(self._build_topbar())
        content_layout.addSpacing(16)
        content_layout.addWidget(self._build_hero())
        content_layout.addSpacing(16)
        content_layout.addLayout(self._build_quick_row())
        content_layout.addSpacing(22)
        content_layout.addLayout(
            self._section_head("Protection modules", "Toggle all", on_link_click=self._toggle_all_modules)
        )
        content_layout.addSpacing(10)
        content_layout.addLayout(self._build_modules_grid())
        content_layout.addSpacing(18)
        content_layout.addLayout(self._build_lower_grid())
        content_layout.addStretch()

        layout.addWidget(scroll)

        self._refresh_modules()
        self._update_protection_state()
        self._refresh_stats()
        self._refresh_log()

        self.main_window.logger.add_callback(self._on_log_added)
        rt = getattr(self.main_window, "realtime", None)
        if rt is not None and hasattr(rt, "health_changed"):
            rt.health_changed.connect(
                self._on_realtime_health_changed, Qt.ConnectionType.QueuedConnection
            )

    def _on_realtime_health_changed(self, _state: str) -> None:
        self._update_protection_state()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Status")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()

        bell = QPushButton()
        bell.setProperty("class", "iconBtn")
        bell.setFixedSize(46, 46)
        bell.setToolTip("Recent Alerts & Activity")
        bell.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        if get_icon:
            bell.setIcon(get_icon("bell", "dim", 32))
            bell.setIconSize(QSize(28, 28))
        bell.clicked.connect(self._open_alerts_dialog)

        help_btn = QPushButton()
        help_btn.setProperty("class", "iconBtn")
        help_btn.setFixedSize(46, 46)
        help_btn.setToolTip("About Sentinel & Detection Testing")
        help_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        if get_icon:
            help_btn.setIcon(get_icon("help_circle", "dim", 32))
            help_btn.setIconSize(QSize(28, 28))
        help_btn.clicked.connect(self._open_help_dialog)

        row.addWidget(bell)
        row.addWidget(help_btn)
        return row

    def _build_hero(self):
        card = QFrame()
        card.setObjectName("heroCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        outer = QHBoxLayout(card)
        outer.setContentsMargins(26, 22, 26, 22)
        outer.setSpacing(24)

        self.ring = StatusRing()
        outer.addWidget(self.ring, 0, Qt.AlignmentFlag.AlignVCenter)

        mid = QVBoxLayout()
        mid.setSpacing(5)
        self.hero_eyebrow = QLabel("●  REAL-TIME SHIELD ACTIVE")
        self.hero_eyebrow.setObjectName("heroEyebrow")
        self.hero_eyebrow.setWordWrap(True)
        self.hero_title = QLabel("Sentinel protection active")
        self.hero_title.setObjectName("heroTitle")
        self.hero_title.setWordWrap(True)
        self.hero_desc = QLabel(
            "Local protection modules are running. Sentinel monitors watched folders "
            "in user mode while preserving existing OS antivirus state."
        )
        self.hero_desc.setObjectName("heroDesc")
        self.hero_desc.setWordWrap(True)
        mid.addWidget(self.hero_eyebrow)
        mid.addWidget(self.hero_title)
        mid.addSpacing(3)
        mid.addWidget(self.hero_desc)
        mid.addSpacing(12)

        meta_row = QHBoxLayout()
        meta_row.setSpacing(10)
        self.last_scan_lbl = self._meta_block("LAST SCAN", "Never")
        self.files_checked_lbl = self._meta_block("FILES", "0")
        self.definitions_lbl = self._meta_block("BUILD", self.sig_db.version)
        meta_row.addWidget(self.last_scan_lbl[0])
        meta_row.addWidget(self.files_checked_lbl[0])
        meta_row.addWidget(self.definitions_lbl[0])
        meta_row.addStretch()
        mid.addLayout(meta_row)
        mid.addSpacing(8)

        facts_row = QGridLayout()
        facts_row.setHorizontalSpacing(10)
        facts_row.setVerticalSpacing(8)
        facts_row.setColumnStretch(0, 1)
        facts_row.setColumnStretch(1, 1)
        self.sentinel_fact_lbl = self._meta_block("SENTINEL", "Checking…", elide=False)
        self.win_reg_fact_lbl = self._meta_block("WINDOWS REG", "Unknown", elide=False)
        self.primary_av_fact_lbl = self._meta_block("PRIMARY AV", "Not confirmed", elide=False)
        self.defender_fact_lbl = self._meta_block("DEFENDER", "Unknown", elide=False)
        facts_row.addWidget(self.sentinel_fact_lbl[0], 0, 0)
        facts_row.addWidget(self.win_reg_fact_lbl[0], 0, 1)
        facts_row.addWidget(self.primary_av_fact_lbl[0], 1, 0)
        facts_row.addWidget(self.defender_fact_lbl[0], 1, 1)
        mid.addLayout(facts_row)
        mid.addStretch()
        outer.addLayout(mid, 1)

        actions_wrap = QWidget()
        actions_wrap.setMinimumWidth(220)
        actions = QVBoxLayout(actions_wrap)
        actions.setContentsMargins(0, 0, 0, 0)
        actions.setSpacing(10)
        actions.addStretch()

        self.scan_btn = QPushButton("Run Smart Scan")
        self.scan_btn.setObjectName("scanBtn")
        self.scan_btn.setMinimumSize(220, 52)
        self.scan_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        if get_icon:
            self.scan_btn.setIcon(get_icon("search", "dark", 24))
            self.scan_btn.setIconSize(QSize(24, 24))
        self.scan_btn.clicked.connect(self.start_scan)

        self.schedule_btn = QPushButton("Schedule Scan")
        self.schedule_btn.setObjectName("scheduleBtn")
        self.schedule_btn.setMinimumSize(220, 48)
        self.schedule_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.schedule_btn.setIcon(make_calendar_icon(TEXT, 20))
        self.schedule_btn.setIconSize(QSize(20, 20))
        self.schedule_btn.clicked.connect(self._open_schedule_dialog)

        actions.addWidget(self.scan_btn)
        actions.addWidget(self.schedule_btn)

        self.progress_wrap = QWidget()
        pw_lay = QVBoxLayout(self.progress_wrap)
        pw_lay.setContentsMargins(0, 6, 0, 0)
        pw_lay.setSpacing(5)
        prow = QHBoxLayout()
        self.scan_file_lbl = QLabel("Preparing…")
        self.scan_file_lbl.setObjectName("scanFileLbl")
        self.scan_pct_lbl = QLabel("0%")
        self.scan_pct_lbl.setObjectName("scanPctLbl")
        prow.addWidget(self.scan_file_lbl)
        prow.addStretch()
        prow.addWidget(self.scan_pct_lbl)
        pw_lay.addLayout(prow)
        self.scan_bar = QProgressBar()
        self.scan_bar.setObjectName("scanBar")
        self.scan_bar.setTextVisible(False)
        self.scan_bar.setFixedHeight(6)
        self.scan_bar.setRange(0, 100)
        pw_lay.addWidget(self.scan_bar)
        self.progress_wrap.hide()

        actions.addWidget(self.progress_wrap)
        actions.addStretch()
        outer.addWidget(actions_wrap)

        return card

    def _meta_block(self, label, value, *, elide: bool = True):
        chip = QFrame()
        chip.setProperty("class", "metaChip")
        chip.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(chip)
        lay.setContentsMargins(10, 7, 12, 7)
        lay.setSpacing(2)
        lbl = QLabel(label)
        lbl.setProperty("class", "metaLabel")
        val = _ElidingLabel(str(value)) if elide else QLabel(str(value))
        val.setProperty("class", "metaValue")
        lay.addWidget(lbl)
        lay.addWidget(val)
        return chip, val

    def _build_quick_row(self):
        grid = QGridLayout()
        grid.setSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)

        summary = self.sig_db.get_summary()

        self.network_card = QuickCard(
            "wifi",
            "rgba(76,141,255,34)",
            BLUE,
            "Network Inspector",
            "Inspect live local sockets and configure firewall monitoring rules.",
            on_click=lambda: self.main_window._navigate_to("firewall"),
        )
        self.definitions_card = QuickCard(
            "refresh_sync",
            MINT_DIM,
            MINT,
            "Virus Definitions",
            f"Build {summary['version']} active ({summary['total']} hashes, rules & signatures).",
            on_click=lambda: self.main_window._navigate_to("settings"),
        )
        self.performance_card = QuickCard(
            "behavior_shield",
            "rgba(255,178,56,34)",
            AMBER,
            "Performance",
            "Inspect CPU/RAM health, startup apps, and clean local caches.",
            on_click=lambda: self.main_window._navigate_to("performance"),
        )
        self.quarantine_card = QuickCard(
            "virus",
            "rgba(255,82,102,34)",
            CORAL,
            "Quarantine",
            f"{self.main_window.quarantine.get_count()} item(s) isolated and waiting for review.",
            on_click=lambda: self.main_window._navigate_to("quarantine"),
        )

        grid.addWidget(self.network_card, 0, 0)
        grid.addWidget(self.definitions_card, 0, 1)
        grid.addWidget(self.performance_card, 0, 2)
        grid.addWidget(self.quarantine_card, 0, 3)
        return grid

    def _section_head(self, title, link_text, on_link_click=None):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        if link_text:
            link = QLabel(link_text)
            link.setObjectName("sectionLink")
            if on_link_click:
                link.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
                link.mousePressEvent = lambda _e: on_link_click()
            row.addWidget(link)
        return row

    def _build_modules_grid(self):
        grid = QGridLayout()
        grid.setSpacing(12)
        for col in range(3):
            grid.setColumnStretch(col, 1)
        self.module_cards = {}

        icon_mapping = {
            "file_shield": "file_shield",
            "web_shield": "web_shield",
            "email_guard": "email_guard",
            "firewall": "firewall",
            "ransomware_shield": "shield_alert",
            "behavior_shield": "behavior_shield",
        }
        defs = list(self.main_window.modules.get_module_definitions())
        for idx, (key, name, desc, _default, _premium) in enumerate(defs):
            checked = self.main_window.modules.get_module_state(key)
            icon_name = icon_mapping.get(key, "shield_check")
            card = ModuleCard(
                icon_name,
                name,
                desc,
                checked=checked,
                premium=False,
                on_toggle=lambda c, k=key: self._on_module_toggle(k, c),
            )
            self.module_cards[key] = card
            grid.addWidget(card, idx // 3, idx % 3)
        return grid

    def _build_lower_grid(self):
        row = QHBoxLayout()
        row.setSpacing(16)

        stats = QFrame()
        stats.setObjectName("statsCard")
        stats.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        s_lay = QVBoxLayout(stats)
        s_lay.setContentsMargins(20, 16, 20, 16)
        s_lay.setSpacing(4)
        head = QLabel("This month")
        head.setObjectName("sectionHead")
        s_lay.addWidget(head)
        s_lay.addSpacing(8)

        self.stat_items = []
        stat_configs = [
            ("Threats blocked", "threats_blocked", CORAL),
            ("Sites blocked", "sites_blocked", MINT),
            ("Scans completed", "scans_completed", TEXT),
            ("Files checked", "files_checked", TEXT),
            ("Avg. scan time", "avg_scan_time", TEXT),
        ]
        for idx, (label, key, color) in enumerate(stat_configs):
            if idx > 0:
                s_lay.addWidget(hline())
            srow = QHBoxLayout()
            srow.setContentsMargins(0, 7, 0, 7)
            l = QLabel(label)
            l.setProperty("class", "statLabel")
            v = QLabel("0")
            v.setStyleSheet(
                f"font-family: '{FONT_MONO}'; font-size: 15.5px; font-weight: 700; color: {color};"
            )
            srow.addWidget(l)
            srow.addStretch()
            srow.addWidget(v)
            s_lay.addLayout(srow)
            self.stat_items.append((key, v))

        logc = QFrame()
        logc.setObjectName("logCard")
        logc.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        l_lay = QVBoxLayout(logc)
        l_lay.setContentsMargins(20, 16, 20, 14)
        l_lay.setSpacing(10)
        log_head = QLabel("Activity log")
        log_head.setObjectName("sectionHead")
        l_lay.addWidget(log_head)

        self.log_list = QListWidget()
        self.log_list.setObjectName("logList")
        self.log_list.setFrameShape(QFrame.Shape.NoFrame)
        self.log_list.setMaximumHeight(245)
        self.log_list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        l_lay.addWidget(self.log_list)

        row.addWidget(stats, 10)
        row.addWidget(logc, 13)
        return row

    def _on_module_toggle(self, key, checked):
        self.main_window.modules.set_module_state(key, checked)
        if key == "file_shield" and hasattr(self.main_window, "realtime"):
            if checked:
                self.main_window.realtime.enable()
            else:
                self.main_window.realtime.disable()
        self.main_window.logger.log_module_toggled(
            self.main_window.modules.get_module_display_name(key), checked
        )
        self._update_protection_state()
        if hasattr(self.main_window, "_sync_tray_protection_state"):
            self.main_window._sync_tray_protection_state()

    def _toggle_all_modules(self):
        defs = self.main_window.modules.get_module_definitions()
        enable_all = self.main_window.modules.get_active_count() < self.main_window.modules.get_total_count()
        for key, *_ in defs:
            self.main_window.modules.set_module_state(key, enable_all)
        if hasattr(self.main_window, "realtime"):
            if enable_all:
                self.main_window.realtime.enable()
            else:
                self.main_window.realtime.disable()
        self._refresh_modules()
        self._update_protection_state()
        if hasattr(self.main_window, "_sync_tray_protection_state"):
            self.main_window._sync_tray_protection_state()
        self.main_window.logger.log(
            "INFO", f"All protection modules {'enabled' if enable_all else 'disabled'}"
        )

    def set_windows_status(self, windows_status: WindowsProtectionStatus | None) -> None:
        """Apply externally queried read-only Windows Security Center diagnostics and refresh UI."""
        self._windows_status = windows_status
        self._update_protection_state()

    def _update_protection_state(self):
        active = self.main_window.modules.get_active_count()
        total = self.main_window.modules.get_total_count()
        rt = getattr(self.main_window, "realtime", None)
        rt_health = rt.get_health() if rt is not None and hasattr(rt, "get_health") else {}
        engine = getattr(rt, "_engine", None) if rt is not None else None
        unified = aggregate_protection_health(
            engine=engine,
            realtime_health=rt_health or None,
            windows_status=self._windows_status,
            include_windows_diagnostics=False,
        )
        self._unified_status = unified

        rt_stats = rt.get_statistics() if rt is not None else {}
        realtime_on = bool(rt_health.get("enabled", rt_stats.get("enabled", False)))
        rt_errors = int(rt_health.get("monitoring_errors", rt_stats.get("monitoring_errors", 0)))
        rt_unrecovered = int(rt_health.get("unrecovered_drops", 0))
        pending_jobs = int(rt_health.get("pending_recovery_jobs", 0))
        failed_roots = dict(rt_health.get("failed_roots", {}) or {})
        tamper_issues = list(rt_health.get("tamper_issues", []) or [])
        startup_status = str(rt_health.get("startup_reconcile_status", "not_run"))
        coverage_pct = int(round(float(rt_health.get("coverage_ratio", 1.0)) * 100.0))
        rt_state = unified.state

        degraded = (
            unified.degraded
            or rt_errors > 0
            or rt_unrecovered > 0
            or pending_jobs > 0
            or len(failed_roots) > 0
            or len(tamper_issues) > 0
            or startup_status in ("pending", "in_progress", "partial", "failed")
        )

        # Populate distinct Section 7 facts (never collapsed into one generic "Protected" badge)
        if active == 0:
            sentinel_fact = "Paused"
        elif degraded:
            sentinel_fact = "Degraded" if rt_state != "error" else "Error"
        elif active < total:
            sentinel_fact = f"Partial ({active}/{total})"
        elif unified.system_wide_coverage:
            sentinel_fact = "Active (kernel + user)"
        elif realtime_on:
            sentinel_fact = "Active (user-mode)"
        else:
            sentinel_fact = "Active (on-demand)"
        self.sentinel_fact_lbl[1].setText(sentinel_fact)

        reg_map = {
            RegistrationState.PRIMARY_CONFIRMED.value: "Confirmed",
            RegistrationState.REGISTERED_NOT_PRIMARY.value: "Registered (not primary)",
            RegistrationState.NOT_REGISTERED.value: "Not registered",
            RegistrationState.PROTECTION_DEGRADED.value: "Degraded (withheld)",
            RegistrationState.UNKNOWN.value: "Unknown",
        }
        self.win_reg_fact_lbl[1].setText(
            reg_map.get(unified.windows_registration_state, unified.windows_registration_state)
        )
        self.primary_av_fact_lbl[1].setText(
            "Confirmed" if unified.primary_av_confirmed else "Not primary"
        )
        def_map = {
            "enabled": "Active",
            "disabled": "Disabled",
            "unknown": "Unknown",
        }
        self.defender_fact_lbl[1].setText(def_map.get(unified.defender_realtime_state, "Unknown"))

        if active == total and total > 0:
            if degraded:
                details: list[str] = []
                if failed_roots:
                    details.append(f"{len(failed_roots)} failed root(s), {coverage_pct}% coverage")
                if pending_jobs > 0 or rt_unrecovered > 0:
                    details.append(f"{max(pending_jobs, rt_unrecovered)} recovery pending")
                if startup_status in ("pending", "in_progress", "partial", "failed"):
                    details.append(f"startup check {startup_status}")
                if tamper_issues:
                    details.append(f"{len(tamper_issues)} integrity alert(s)")
                if not unified.definitions_current:
                    details.append(f"definitions {unified.definition_freshness}")
                if not unified.update_healthy:
                    details.append("definition update failed")
                if not unified.remediation_ready:
                    details.append("quarantine unavailable")
                if unified.failed_detectors or unified.degraded_detectors:
                    details.append("detector degraded")
                if rt_errors > 0 and not details:
                    details.append(f"{rt_errors} monitor error(s)")
                summary_txt = ", ".join(details) if details else "reduced coverage"
                self.hero_eyebrow.setText(
                    f"●  SENTINEL {rt_state.upper()} ({summary_txt})"
                )
                self.hero_eyebrow.setStyleSheet(f"color: {CORAL if rt_state == 'error' else AMBER};")
            else:
                scope_txt = (
                    "KERNEL + USER-MODE ACTIVE"
                    if unified.system_wide_coverage
                    else f"USER-MODE SHIELD ACTIVE ({coverage_pct}% roots)"
                    if realtime_on
                    else "ON-DEMAND MODULES ACTIVE"
                )
                self.hero_eyebrow.setText(f"●  {scope_txt}")
                self.hero_eyebrow.setStyleSheet(f"color: {MINT};")

            self.hero_title.setText(
                "Protection health degraded" if degraded else "Sentinel protection active"
            )
            if not degraded:
                if unified.system_wide_coverage:
                    self.hero_desc.setText(
                        f"All {total} modules, definitions ({unified.definition_version}), and native "
                        "service/driver enforcement are healthy."
                    )
                else:
                    self.hero_desc.setText(
                        f"All {total} modules and definitions ({unified.definition_version}) are healthy "
                        f"for user-mode watched folders ({coverage_pct}% coverage). Kernel driver / MVI "
                        "primary OS registration is not active."
                    )
            else:
                reason_bits = list(unified.reasons[:3])
                self.hero_desc.setText(
                    "Protection coverage or health is degraded: "
                    + ("; ".join(reason_bits) + ". " if reason_bits else "")
                    + "Review health diagnostics before relying on real-time enforcement."
                )
            if not self.scanning:
                ring_color = CORAL if rt_state == "error" else (AMBER if degraded else MINT)
                self.ring.set_color(ring_color)
                self.ring.set_progress(100.0 if not failed_roots else float(coverage_pct))
                self.ring.set_idle_pulse(True)
                self.ring.status_lbl.setText(
                    "Error" if rt_state == "error" else ("Degraded" if degraded else "Active")
                )
                self.ring.sub_lbl.setText(
                    f"{active}/{total} modules\n{'kernel+user' if unified.system_wide_coverage else 'user-mode'}"
                )
        elif active > 0:
            self.hero_eyebrow.setText("●  PARTIAL PROTECTION")
            self.hero_eyebrow.setStyleSheet(f"color: {AMBER};")
            self.hero_title.setText("Some modules are turned off")
            self.hero_desc.setText(
                f"{active} of {total} protection modules are active. Enable remaining modules "
                "below for full user-mode coverage."
            )
            if not self.scanning:
                self.ring.set_color(AMBER)
                self.ring.set_progress(round((active / total) * 100.0, 1))
                self.ring.set_idle_pulse(True)
                self.ring.status_lbl.setText("Partial")
                self.ring.sub_lbl.setText(f"{active}/{total} modules active")
        else:
            self.hero_eyebrow.setText("●  PROTECTION DISABLED")
            self.hero_eyebrow.setStyleSheet(f"color: {CORAL};")
            self.hero_title.setText("Protection is turned off")
            self.hero_desc.setText(
                "All protection modules are disabled. Turn on File System Shield or toggle "
                "all modules below."
            )
            if not self.scanning:
                self.ring.set_color(CORAL)
                self.ring.set_progress(0.0)
                self.ring.set_idle_pulse(False)
                self.ring.status_lbl.setText("Paused")
                self.ring.sub_lbl.setText("0 modules active")

    def _refresh_modules(self):
        for key, card in self.module_cards.items():
            checked = self.main_window.modules.get_module_state(key)
            card.set_checked(checked)

    def _refresh_stats(self):
        stats = self.main_window.db.get_monthly_stats()
        for key, label in self.stat_items:
            if key in stats:
                label.setText(str(stats[key]))

        last_scan = self.main_window.db.get_last_scan_display()
        self.last_scan_lbl[1].setText(last_scan)

        total_checked = self.main_window.db.get_stat("files_checked_total")
        self.files_checked_lbl[1].setText(f"{total_checked:,}")

        summary = self.sig_db.get_summary()
        self.definitions_lbl[1].setText(str(summary["version"]))

        # Update quick card descriptions dynamically
        def_desc = self.definitions_card.findChildren(QLabel)
        for lbl in def_desc:
            if lbl.property("class") == "quickDesc":
                lbl.setText(
                    f"Build {summary['version']} active ({summary['total']} hashes, rules & signatures)."
                )
        q_count = self.main_window.quarantine.get_count()
        for lbl in self.quarantine_card.findChildren(QLabel):
            if lbl.property("class") == "quickDesc":
                lbl.setText(f"{q_count} item(s) isolated and waiting for review.")

    def _refresh_log(self):
        self.log_list.clear()
        logs = self.main_window.logger.get_recent_logs(50)
        for log in logs:
            self._add_log_row(log)

    def _add_log_row(self, log: LogEntry, top=False):
        item = QListWidgetItem()
        widget = LogRow(log.time_str, log.tag, log.message)
        item.setSizeHint(widget.sizeHint())
        if top:
            self.log_list.insertItem(0, item)
        else:
            self.log_list.addItem(item)
        self.log_list.setItemWidget(item, widget)

    def _on_log_added(self, log: LogEntry):
        # Thread-safe marshal onto GUI thread
        self.log_received.emit(log)

    def _on_log_added_ui(self, log: LogEntry):
        self._add_log_row(log, top=True)
        while self.log_list.count() > 150:
            stale_item = self.log_list.takeItem(self.log_list.count() - 1)
            del stale_item

    def _open_schedule_dialog(self):
        dlg = ScheduleScanDialog(
            self.main_window.scheduler,
            parent=self,
            on_changed=self._on_schedules_changed,
        )
        dlg.exec()

    def _on_schedules_changed(self):
        scans_page = self.main_window.pages.get("scans")
        if scans_page and hasattr(scans_page, "_refresh_schedules"):
            scans_page._refresh_schedules()

    def _open_alerts_dialog(self):
        dlg = QDialog(self)
        dlg.setWindowTitle("Recent Activity, Capabilities & Alerts")
        dlg.setMinimumSize(620, 460)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        rt = getattr(self.main_window, "realtime", None)
        rt_health = rt.get_health() if rt is not None and hasattr(rt, "get_health") else None
        engine = getattr(rt, "_engine", None) if rt is not None else None
        cap_report = CapabilityRegistry.collect(
            engine=engine,
            realtime_health=rt_health,
            windows_status=self._windows_status,
            include_windows_diagnostics=False,
        )

        cap_head = QLabel(
            f"Capability Matrix ({cap_report.summary['implemented']}/{cap_report.summary['total']} implemented, "
            f"{cap_report.summary['validated']} validated)"
        )
        cap_head.setObjectName("sectionHead")
        lay.addWidget(cap_head)

        cap_list = QListWidget()
        cap_list.setObjectName("capabilityList")
        cap_list.setMaximumHeight(130)
        for cap in cap_report.capabilities:
            cap_list.addItem(
                f"[{cap.mode}] {cap.title} — "
                f"impl={cap.implemented} sup={cap.supported} run={cap.running} val={cap.validated}"
            )
        lay.addWidget(cap_list)

        wfp_summary = "WFP Callout Bridge: idle (audit_only, implemented_not_validated)"
        parity_mgr = getattr(engine, "_parity_manager", None) if engine is not None else None
        if parity_mgr is not None and hasattr(parity_mgr, "parity_status"):
            try:
                p_stat = parity_mgr.parity_status()
                wfp_summary = (
                    "WFP Callout Bridge (native/sentinel_wfp): "
                    f"mode={p_stat.get('policy_mode', 'audit_only')} | "
                    f"inspected={p_stat.get('wfp_events_inspected', 0)} | "
                    f"blocked={p_stat.get('wfp_connections_blocked', 0)} | "
                    "status=implemented_not_validated"
                )
            except Exception:
                pass
        wfp_label = QLabel(wfp_summary)
        wfp_label.setObjectName("wfpTelemetryLabel")
        wfp_label.setStyleSheet(f"color: {TEXT_DIM}; font-family: '{FONT_MONO}'; font-size: 11px;")
        wfp_label.setWordWrap(True)
        lay.addWidget(wfp_label)

        try:
            from sentinel.engine.integrations.windows_service import NativeComponentManager

            sp = NativeComponentManager().query_surface_status()
            active = ", ".join(sp.get("active_surfaces") or []) or "none"
            surface_summary = (
                "Kernel Surface Policy (read-only, CLI opt-in only): "
                f"mode={sp.get('active_mode', 'telemetry_only')} | "
                f"surfaces={active} | "
                f"kill_switch={sp.get('kill_switch_active', False)} | "
                f"status={sp.get('implementation_status', 'implemented_not_validated')}"
            )
        except Exception:
            surface_summary = (
                "Kernel Surface Policy (read-only, CLI opt-in only): "
                "mode=telemetry_only | surfaces=none | kill_switch=False | "
                "status=implemented_not_validated"
            )
        surface_label = QLabel(surface_summary)
        surface_label.setObjectName("kernelSurfaceStatusLabel")
        surface_label.setStyleSheet(f"color: {TEXT_DIM}; font-family: '{FONT_MONO}'; font-size: 11px;")
        surface_label.setWordWrap(True)
        lay.addWidget(surface_label)

        pg_head = QLabel("Process Graph & Correlated Behavioral Chains")
        pg_head.setObjectName("sectionHead")
        lay.addWidget(pg_head)
        pg_list = QListWidget()
        pg_list.setObjectName("processGraphList")
        pg_list.setMaximumHeight(120)
        if engine is not None and hasattr(engine, "get_process_graph_snapshot"):
            pg = engine.get_process_graph_snapshot(include_exited=True)
            pg_list.addItem(
                f"Generations: active={pg.get('active_count', 0)}, "
                f"exited={pg.get('exited_count', 0)}, "
                f"chains={len(pg.get('behavioral_chains', []))}"
            )
            for chain in pg.get("behavioral_chains", []):
                pg_list.addItem(
                    f"[CHAIN:{str(chain.get('severity', 'info')).upper()}] "
                    f"{chain.get('chain_id', '')}: {chain.get('summary', '')}"
                )
        else:
            pg_list.addItem("Process graph not initialized yet.")
        lay.addWidget(pg_list)

        reg_head = QLabel("Reversible Registry Rollback Snapshots")
        reg_head.setObjectName("sectionHead")
        lay.addWidget(reg_head)
        reg_list = QListWidget()
        reg_list.setObjectName("registrySnapshotsList")
        reg_list.setMaximumHeight(110)

        def _populate_registry_snapshots() -> None:
            reg_list.clear()
            if engine is None or not hasattr(engine, "get_registry_rollback_snapshots"):
                reg_list.addItem("Registry snapshot store unavailable.")
                return
            snaps = engine.get_registry_rollback_snapshots()
            if not snaps:
                reg_list.addItem("No registry rollback snapshots captured yet.")
                return
            for snap in snaps:
                state = "RESTORED" if snap.get("restored") else "PENDING"
                val_suffix = f"\\{snap['value_name']}" if snap.get("value_name") else ""
                item = QListWidgetItem(
                    f"[{state}] {snap.get('snapshot_id', '')} — "
                    f"{snap.get('key_path', '')}{val_suffix} (rule={snap.get('rule_id', '')})"
                )
                item.setData(Qt.ItemDataRole.UserRole, snap.get("snapshot_id", ""))
                reg_list.addItem(item)

        _populate_registry_snapshots()
        lay.addWidget(reg_list)

        rollback_btn = QPushButton("Rollback Selected Snapshot")
        rollback_btn.setObjectName("rollbackSnapshotBtn")
        rollback_btn.setProperty("class", "secondaryBtn")
        rollback_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))

        def _rollback_selected_snapshot() -> None:
            current = reg_list.currentItem()
            snap_id = current.data(Qt.ItemDataRole.UserRole) if current is not None else ""
            if not snap_id or engine is None or not hasattr(engine, "rollback_registry_snapshot"):
                return
            ans = QMessageBox.question(
                dlg,
                "Confirm Registry Rollback",
                f"Restore captured registry snapshot '{snap_id}'?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
            engine.rollback_registry_snapshot(str(snap_id))
            _populate_registry_snapshots()

        rollback_btn.clicked.connect(_rollback_selected_snapshot)
        lay.addWidget(rollback_btn)

        head = QLabel("Recent Security Events & Incident Timeline")
        head.setObjectName("sectionHead")
        lay.addWidget(head)

        events = QListWidget()
        events.setObjectName("logList")
        if engine is not None and hasattr(engine, "get_incident_timeline"):
            tl = engine.get_incident_timeline(limit=30)
            for ev in tl.get("events", []):
                events.addItem(
                    f"[TIMELINE:{ev['severity'].upper()}] [{ev['stage']}] {ev['event_type']} "
                    f"{ev['target']} ({ev['reason_code']})"
                )
        for log in self.main_window.logger.get_recent_logs(100):
            events.addItem(f"[{log.time_str}] [{log.tag}] {log.message}")
        if events.count() == 0:
            events.addItem("No recorded activity yet. Run a scan to generate live events.")
        lay.addWidget(events, 1)

        btn_row = QHBoxLayout()
        clear_btn = QPushButton("Clear Logs")
        clear_btn.setProperty("class", "secondaryBtn")
        clear_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))

        def clear_all():
            self.main_window.db.clear_logs()
            self._refresh_log()
            events.clear()
            events.addItem("Activity log cleared.")

        clear_btn.clicked.connect(clear_all)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch()

        close_btn = QPushButton("Close")
        close_btn.setObjectName("scanBtn")
        close_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        close_btn.clicked.connect(dlg.accept)
        btn_row.addWidget(close_btn)
        lay.addLayout(btn_row)
        dlg.exec()

    def _open_help_dialog(self):
        summary = self.sig_db.get_summary()
        dlg = QDialog(self)
        dlg.setWindowTitle("About Sentinel")
        dlg.setMinimumWidth(480)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(24, 24, 24, 24)
        lay.setSpacing(12)

        title = QLabel("Sentinel Open-Source Security Suite")
        title.setStyleSheet(
            f"font-family: '{FONT_DISPLAY}'; font-size: 18px; font-weight: 700; color: {TEXT};"
        )
        lay.addWidget(title)

        info = QLabel(
            f"Definitions build: {summary['version']}\n"
            f"Loaded signatures: {summary['total']} "
            f"(Hashes: {summary['hashes'] + summary['known_hashes']}, "
            f"YARA rules: {summary['yara_rules']}, "
            f"Extensions/Heuristics: {summary['extensions'] + summary['double_extensions']})\n\n"
            "EICAR Detection Test String:\n"
            f"{EICAR_STRING.decode('ascii')}"
        )
        info.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        info.setWordWrap(True)
        info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(info)

        btn_row = QHBoxLayout()
        settings_btn = QPushButton("Open Settings")
        settings_btn.setProperty("class", "secondaryBtn")
        settings_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))

        def go_settings():
            dlg.accept()
            self.main_window._navigate_to("settings")

        settings_btn.clicked.connect(go_settings)
        btn_row.addWidget(settings_btn)
        btn_row.addStretch()

        close_btn = QPushButton("Close")
        close_btn.setObjectName("scanBtn")
        close_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        close_btn.clicked.connect(dlg.accept)
        btn_row.addWidget(close_btn)
        lay.addLayout(btn_row)
        dlg.exec()

    def start_scan(self):
        if self.scanning:
            return

        self.scanning = True
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Scanning…")
        self.progress_wrap.show()
        self.scan_bar.setValue(0)
        self.ring.set_color(BLUE)
        self.ring.start_sweep()
        self.ring.status_lbl.setText("Scanning")
        self.ring.sub_lbl.setText("Checking files…")

        self.main_window.logger.log_scan_started("quick")

        self.scan_engine = ScanEngine(
            ScanType.QUICK,
            settings=self.main_window.settings,
            logger=self.main_window.logger,
            quarantine=self.main_window.quarantine,
        )
        self.scan_engine.progress.connect(self._on_scan_progress, Qt.ConnectionType.QueuedConnection)
        self.scan_engine.threat_found.connect(self._on_threat_found, Qt.ConnectionType.QueuedConnection)
        self.scan_engine.finished.connect(self._on_scan_finished, Qt.ConnectionType.QueuedConnection)
        self.scan_engine.start()

    def _on_scan_progress(self, pct, current_file):
        self.scan_bar.setValue(pct)
        self.scan_pct_lbl.setText(f"{pct}%")
        self.scan_file_lbl.setText(current_file)
        self.ring.set_progress(pct)

    def _on_threat_found(self, threat: ThreatItem):
        self.main_window.logger.log_threat_found(threat.path, threat.threat_type.value)

    def _on_scan_finished(self, report):
        self.scanning = False
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Run Smart Scan")
        self.ring.stop_sweep()
        self.ring.set_progress(100)
        self.progress_wrap.hide()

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

        if report.threats_found > 0:
            self.ring.set_color(CORAL)
            self.ring.status_lbl.setText(f"{report.threats_found} Threat(s)")
            self.ring.sub_lbl.setText(f"{report.files_checked:,} files checked")
        elif getattr(report, "cancelled", False) or not getattr(report, "inspection_complete", True):
            self.ring.set_color(AMBER)
            self.ring.status_lbl.setText(
                "Cancelled" if getattr(report, "cancelled", False) else "Incomplete"
            )
            self.ring.sub_lbl.setText(f"{report.files_checked:,} checked (incomplete)")
        else:
            self._update_protection_state()

        self._refresh_stats()
        self.main_window.update_quarantine_badge()

        scans_page = self.main_window.pages.get("scans")
        if scans_page and hasattr(scans_page, "_refresh_history"):
            scans_page._refresh_history()
        quarantine_page = self.main_window.pages.get("quarantine")
        if quarantine_page and hasattr(quarantine_page, "_refresh_quarantine"):
            quarantine_page._refresh_quarantine()
        if report.threats_found > 0 and hasattr(self.main_window, "notify_desktop"):
            self.main_window.notify_desktop(
                "Sentinel Threat Detected",
                f"{report.threats_found} threat(s) found during scan. Click to open Quarantine.",
                target_page="quarantine",
            )
