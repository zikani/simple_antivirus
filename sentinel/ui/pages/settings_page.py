"""Settings page - General Settings, Advanced Settings, exclusions, and definitions."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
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
from sentinel.core.startup import set_startup_enabled
from sentinel.engine.api import SentinelEngine
from sentinel.engine.errors import SentinelEngineError
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater, load_ed25519_public_key
from sentinel.ui.widgets.common import hline, make_icon_label
from sentinel.ui.widgets.toggle_switch import ToggleSwitch
from sentinel.utils.paths import app_data_dir, signatures_path
from sentinel.version import __version__


class _DefinitionUpdateWorker(QThread):
    finished_update = pyqtSignal(bool, str, str, str)

    def __init__(
        self,
        *,
        feed_url: str = "",
        bundle_path: str = "",
        pubkey_path: str = "",
        restore_lkg: bool = False,
        definitions_db_path: Optional[Path] = None,
    ):
        super().__init__()
        self.definitions_db_path = Path(definitions_db_path) if definitions_db_path else None
        self.feed_url = feed_url.strip()
        self.bundle_path = bundle_path.strip()
        self.pubkey_path = pubkey_path.strip()
        self.restore_lkg = restore_lkg

    def run(self) -> None:
        try:
            engine = SentinelEngine.default(definitions_db_path=self.definitions_db_path)
            public_key = None
            if self.pubkey_path:
                public_key = load_ed25519_public_key(Path(self.pubkey_path))

            if self.restore_lkg:
                restored = engine.restore_definitions_lkg()
                if not restored:
                    self.finished_update.emit(
                        False,
                        engine.definition_store.version,
                        "No last-known-good definition snapshot is available to restore.",
                        "error",
                    )
                    return
                ver = engine.definition_store.version
                self.finished_update.emit(
                    True,
                    ver,
                    f"Restored last-known-good definitions snapshot (build {ver}).",
                    "restored",
                )
                return

            if self.bundle_path:
                res = engine.update_definitions_from_file(
                    Path(self.bundle_path),
                    public_key=public_key,
                )
                self.finished_update.emit(
                    True,
                    res.active_version,
                    (
                        f"Verified and applied signed bundle v{res.active_version} "
                        f"({res.entries_applied} hashes, {res.yara_rules_applied} YARA rules)."
                    ),
                    "updated",
                )
                return

            if self.feed_url:
                res = engine.update_definitions_from_url(
                    self.feed_url,
                    public_key=public_key,
                )
                self.finished_update.emit(
                    True,
                    res.active_version,
                    (
                        f"Downloaded and verified definitions v{res.active_version} "
                        f"({res.entries_applied} hashes, {res.yara_rules_applied} YARA rules)."
                    ),
                    "updated",
                )
                return

            upgraded = engine.sync_baseline_definitions(force=True)
            ver = engine.definition_store.version
            msg = (
                f"Upgraded local verified definitions to build {ver}."
                if upgraded
                else f"Local verified definitions verified and reloaded (build {ver})."
            )
            self.finished_update.emit(True, ver, msg, "synced")
        except (SentinelEngineError, OSError, ValueError) as exc:
            self.finished_update.emit(False, "", str(exc), "error")
        except Exception as exc:
            self.finished_update.emit(False, "", f"Unexpected definition update error: {exc}", "error")


class SettingsPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.sig_db = SignatureDatabase()
        self.toggles: dict[str, ToggleSwitch] = {}
        self._def_worker: _DefinitionUpdateWorker | None = None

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
        content_layout.addSpacing(18)

        self.admin_policy_banner = self._build_admin_policy_banner()
        content_layout.addWidget(self.admin_policy_banner)
        content_layout.addSpacing(18)

        content_layout.addLayout(self._section_head("Protection"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_protection_settings())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Scanning"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_scanning_settings())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Threat Intelligence"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_definitions())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Quarantine"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_quarantine_settings())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Exclusions"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_exclusions())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Notifications"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_notifications_settings())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Privacy"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_privacy_settings())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Advanced"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_advanced_settings())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("Diagnostics"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_diagnostics_settings())
        content_layout.addSpacing(26)

        content_layout.addLayout(self._section_head("About"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_about())
        content_layout.addStretch()

        layout.addWidget(scroll)
        self._refresh_admin_policy_banner()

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

    def _is_setting_locked(self, key: str) -> bool:
        fn = getattr(self.main_window.settings, "is_locked", None)
        return bool(fn(key)) if callable(fn) else False

    def _build_admin_policy_banner(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 14, 20, 14)
        lay.setSpacing(4)
        self.admin_policy_title = QLabel("Administrator Policy Active")
        self.admin_policy_title.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {BLUE};")
        self.admin_policy_detail = QLabel("")
        self.admin_policy_detail.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        self.admin_policy_detail.setWordWrap(True)
        lay.addWidget(self.admin_policy_title)
        lay.addWidget(self.admin_policy_detail)
        card.hide()
        return card

    def _refresh_admin_policy_banner(self):
        info_fn = getattr(self.main_window.settings, "policy_lock_info", None)
        if not callable(info_fn):
            self.admin_policy_banner.hide()
            return
        info = info_fn()
        if not info.get("has_locks"):
            self.admin_policy_banner.hide()
            return
        keys = ", ".join(info.get("locked_keys", []))
        self.admin_policy_title.setText(
            f"Administrator Policy Active ({info.get('administrator', 'Policy')})"
        )
        self.admin_policy_detail.setText(
            f"{info.get('locked_count', 0)} setting(s) locked by policy ({keys}) "
            "and cannot be modified locally."
        )
        self.admin_policy_banner.show()

    def _add_toggle_row(self, parent_layout: QVBoxLayout, label: str, key: str, description: str):
        locked = self._is_setting_locked(key)
        row = QHBoxLayout()
        row.setContentsMargins(0, 6, 0, 6)

        col = QVBoxLayout()
        col.setSpacing(2)
        display_label = f"{label}  [Locked by administrator policy]" if locked else label
        lbl = QLabel(display_label)
        lbl.setStyleSheet(f"font-size: 13.5px; font-weight: 700; color: {TEXT};")
        desc = QLabel(description)
        desc.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        desc.setWordWrap(True)
        col.addWidget(lbl)
        col.addWidget(desc)

        toggle = ToggleSwitch(checked=bool(getattr(self.main_window.settings, key)))
        toggle.setEnabled(not locked)
        if locked:
            toggle.setToolTip("Locked by administrator policy")
        toggle.toggled.connect(lambda c, k=key: self._on_setting_toggle(k, c))
        self.toggles[key] = toggle

        row.addLayout(col, 1)
        row.addWidget(toggle)
        parent_layout.addLayout(row)

    def _build_protection_settings(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(10)

        self._add_toggle_row(
            lay,
            "Enable real-time shield on launch",
            "realtime_on_startup",
            "Automatically activate File System Shield background monitoring when Sentinel starts.",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Opt in to controlled kernel enforcement (when healthy)",
            "kernel_enforcement_optin",
            "Allow SentinelService & sentinel_minifilter to transition from audit-only mode to controlled "
            "enforcement when signed driver health checks pass (defaults to safe audit-only telemetry).",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Enable loopback clamd-compatible TCP socket",
            "clamd_compat_enabled",
            "Expose an optional 127.0.0.1-only clamd PING/VERSION/SCAN/INSTREAM daemon for local toolchains.",
        )
        lay.addWidget(hline())
        note = QLabel(
            "Self-defense tamper lock and kernel capability telemetry run through the "
            "authoritative engine and Status page."
        )
        note.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        note.setWordWrap(True)
        lay.addWidget(note)
        return card

    def _build_quarantine_settings(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(10)

        self._add_toggle_row(
            lay,
            "Auto-quarantine threats",
            "auto_quarantine",
            "Automatically isolate high-confidence verified threats inside Sentinel's encrypted quarantine vault.",
        )
        lay.addWidget(hline())
        ret_days = getattr(self.main_window.settings, "quarantine_retention_days", 30)
        ret_lbl = QLabel(
            f"Vault recovery policy: AEAD + HMAC verified storage (review retention guidance: {ret_days} days; "
            "weak/contextual detections never auto-quarantine)."
        )
        ret_lbl.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        ret_lbl.setWordWrap(True)
        lay.addWidget(ret_lbl)
        return card

    def _build_notifications_settings(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(10)

        self._add_toggle_row(
            lay,
            "Desktop threat notifications",
            "notifications",
            "Display system tray alerts when real-time monitoring detects suspicious files.",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Start silently in system tray on startup",
            "start_minimized",
            "Launch Sentinel automatically at sign-in silently into the system tray without opening the main window.",
        )
        lay.addWidget(hline())
        self._add_toggle_row(
            lay,
            "Minimize to tray when closing window",
            "minimize_to_tray",
            "Keep background shields and scheduled scans running when closing the window.",
        )
        return card

    def _build_privacy_settings(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(10)

        self._add_toggle_row(
            lay,
            "Verbose local diagnostics logging",
            "local_diagnostics",
            "Record detailed scan roots and file queue counts in Sentinel's local SQLite log only.",
        )
        lay.addWidget(hline())
        priv_note = QLabel(
            "Local-first privacy: scanning, YARA inspection, and quarantine operate locally without uploading "
            "user files or telemetry."
        )
        priv_note.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        priv_note.setWordWrap(True)
        lay.addWidget(priv_note)
        return card

    def _build_scanning_settings(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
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
        self.max_size_spin.setEnabled(not self._is_setting_locked("max_file_size_mb"))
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
        self.sensitivity_combo.setEnabled(not self._is_setting_locked("heuristic_sensitivity"))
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

        self._add_toggle_row(
            lay,
            "Enable local ONNX PE ML classifier",
            "onnx_ml_enabled",
            "Score PE structural features locally via verified ONNX model or calibrated linear baseline.",
        )
        lay.addWidget(hline())

        self._add_toggle_row(
            lay,
            "Verify Windows Authenticode signatures",
            "authenticode_strict",
            "Inspect WIN_CERTIFICATE framing and run WinVerifyTrust chain checks on signed Windows executables.",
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
        cache_toggle.setEnabled(not self._is_setting_locked("scan_cache_enabled"))
        cache_toggle.toggled.connect(lambda c: self._on_setting_toggle("scan_cache_enabled", c))
        self.toggles["scan_cache_enabled"] = cache_toggle

        cache_row.addLayout(cache_col, 1)
        cache_row.addWidget(clear_cache_btn)
        cache_row.addSpacing(8)
        cache_row.addWidget(cache_toggle)
        lay.addLayout(cache_row)
        return card

    def _build_advanced_settings(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(12)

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

    def _build_diagnostics_settings(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(10)

        desc = QLabel(
            "Export a redacted JSON support diagnostics bundle summarizing protection capabilities, "
            "detector health, definition freshness, and incident timeline with secrets, tokens, and personal "
            "user directories scrubbed by default."
        )
        desc.setStyleSheet(f"font-size: 12px; color: {TEXT_DIM};")
        desc.setWordWrap(True)
        lay.addWidget(desc)

        self.freshness_status_lbl = QLabel(self._format_freshness_summary())
        self.freshness_status_lbl.setObjectName("definitionFreshnessSummary")
        self.freshness_status_lbl.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        self.freshness_status_lbl.setWordWrap(True)
        lay.addWidget(self.freshness_status_lbl)

        self.kernel_surface_lbl = QLabel(self._format_kernel_surface_summary())
        self.kernel_surface_lbl.setObjectName("kernelSurfaceReadOnlyStatus")
        self.kernel_surface_lbl.setStyleSheet(f"font-size: 11.5px; color: {TEXT_DIM};")
        self.kernel_surface_lbl.setWordWrap(True)
        lay.addWidget(self.kernel_surface_lbl)

        row = QHBoxLayout()
        export_diag_btn = QPushButton("Export Redacted Support Bundle...")
        export_diag_btn.setProperty("class", "secondaryBtn")
        export_diag_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        export_diag_btn.clicked.connect(self._export_support_bundle)
        row.addWidget(export_diag_btn)
        row.addStretch()
        lay.addLayout(row)

        self.diag_status_lbl = QLabel("")
        self.diag_status_lbl.setStyleSheet(f"color: {MINT}; font-size: 11.5px;")
        self.diag_status_lbl.setWordWrap(True)
        self.diag_status_lbl.hide()
        lay.addWidget(self.diag_status_lbl)
        return card

    def _format_freshness_summary(self) -> str:
        try:
            from sentinel.engine.diagnostics import collect_definition_freshness_report

            rep = collect_definition_freshness_report()
            src_count = len(rep.get("sources") or {})
            return (
                f"Definition sources (read-only): {rep.get('total_entries', 0):,} entries "
                f"({rep.get('unique_entries', 0):,} unique, {rep.get('duplicate_entries', 0):,} duplicates) "
                f"across {src_count} sources · License metadata: {rep.get('license_coverage_pct', 0.0)}% · "
                f"YARA rules: {rep.get('yara_rules', 0):,}"
            )
        except Exception:
            return "Definition sources (read-only): unavailable"

    def _format_kernel_surface_summary(self) -> str:
        try:
            from sentinel.engine.integrations.windows_service import NativeComponentManager

            sp = NativeComponentManager().query_surface_status()
            active = ", ".join(sp.get("active_surfaces") or []) or "none"
            return (
                f"Kernel surface policy (read-only · CLI opt-in only): "
                f"mode={sp.get('active_mode', 'telemetry_only')} | "
                f"enabled_surfaces={active} | "
                f"kill_switch={sp.get('kill_switch_active', False)} | "
                f"status={sp.get('implementation_status', 'implemented_not_validated')}"
            )
        except Exception:
            return (
                "Kernel surface policy (read-only · CLI opt-in only): "
                "mode=telemetry_only | enabled_surfaces=none | kill_switch=False | "
                "status=implemented_not_validated"
            )

    def _build_exclusions(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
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

        lay.addWidget(hline())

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

        self._refresh_exclusions()

        return card

    def _build_definitions(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(12)

        info_row = QHBoxLayout()
        info_row.setSpacing(12)
        info_row.addWidget(make_icon_label("refresh_sync", "rgba(76,141,255,34)", BLUE, size=40, glyph_size=26))
        self.definitions_info_lbl = QLabel()
        self.definitions_info_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        self.definitions_info_lbl.setWordWrap(True)
        info_row.addWidget(self.definitions_info_lbl, 1)
        lay.addLayout(info_row)

        lay.addWidget(hline())

        # Optional signed HTTPS feed URL
        feed_col = QVBoxLayout()
        feed_col.setSpacing(4)
        feed_lbl = QLabel("Signed definition HTTPS feed URL (optional)")
        feed_lbl.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT};")
        feed_col.addWidget(feed_lbl)
        self.feed_url_edit = QLineEdit()
        self.feed_url_edit.setPlaceholderText(
            "https://updates.example.com/sentinel/manifest.json (leave blank for local baseline sync)"
        )
        self.feed_url_edit.setText(self.main_window.settings.definition_update_url)
        self.feed_url_edit.editingFinished.connect(self._save_definition_sources)
        feed_col.addWidget(self.feed_url_edit)
        lay.addLayout(feed_col)

        # Optional pinned Ed25519 public key (.pem)
        key_col = QVBoxLayout()
        key_col.setSpacing(4)
        key_lbl = QLabel("Trusted Ed25519 public key PEM (required for signed remote/bundle updates)")
        key_lbl.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT};")
        key_col.addWidget(key_lbl)
        key_row = QHBoxLayout()
        self.pubkey_path_edit = QLineEdit()
        self.pubkey_path_edit.setPlaceholderText("Path to Ed25519 .pem public key")
        self.pubkey_path_edit.setText(self.main_window.settings.definition_public_key_path)
        self.pubkey_path_edit.editingFinished.connect(self._save_definition_sources)
        browse_key_btn = QPushButton("Browse Key")
        browse_key_btn.setProperty("class", "secondaryBtn")
        browse_key_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        browse_key_btn.clicked.connect(self._browse_public_key)
        key_row.addWidget(self.pubkey_path_edit, 1)
        key_row.addWidget(browse_key_btn)
        key_col.addLayout(key_row)
        lay.addLayout(key_col)

        # Action buttons
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        self.update_defs_btn = QPushButton("Check & Update Definitions")
        self.update_defs_btn.setStyleSheet(
            f"background-color: {MINT}; color: #062017; border: none; border-radius: 6px;"
            " padding: 10px 18px; font-weight: 700; font-size: 13px;"
        )
        self.update_defs_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.update_defs_btn.clicked.connect(self._update_definitions)

        self.install_bundle_btn = QPushButton("Install Signed Bundle...")
        self.install_bundle_btn.setProperty("class", "secondaryBtn")
        self.install_bundle_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.install_bundle_btn.clicked.connect(self._install_signed_bundle)

        self.restore_lkg_btn = QPushButton("Restore Previous (LKG)")
        self.restore_lkg_btn.setProperty("class", "secondaryBtn")
        self.restore_lkg_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.restore_lkg_btn.clicked.connect(self._restore_lkg_definitions)

        btn_row.addWidget(self.update_defs_btn)
        btn_row.addWidget(self.install_bundle_btn)
        btn_row.addWidget(self.restore_lkg_btn)
        btn_row.addStretch()
        lay.addLayout(btn_row)

        self.def_status_lbl = QLabel("")
        self.def_status_lbl.setStyleSheet(f"color: {MINT}; font-size: 11.5px;")
        self.def_status_lbl.setWordWrap(True)
        self.def_status_lbl.hide()
        lay.addWidget(self.def_status_lbl)

        self.def_history_lbl = QLabel("")
        self.def_history_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 11px;")
        self.def_history_lbl.setWordWrap(True)
        lay.addWidget(self.def_history_lbl)

        self._refresh_definitions_label()

        return card

    def _build_about(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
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
        version = QLabel(f"Version {__version__} — All modules unlocked under GPL-3.0")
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
        self._refresh_admin_policy_banner()
        self._refresh_exclusions()
        self._refresh_definitions_label()
        for key, toggle in self.toggles.items():
            locked = self._is_setting_locked(key)
            toggle.blockSignals(True)
            toggle.setChecked(bool(getattr(self.main_window.settings, key)))
            toggle.setEnabled(not locked)
            toggle.blockSignals(False)

        self.max_size_spin.blockSignals(True)
        self.max_size_spin.setValue(self.main_window.settings.max_file_size_mb)
        self.max_size_spin.setEnabled(not self._is_setting_locked("max_file_size_mb"))
        self.max_size_spin.blockSignals(False)

        self.sensitivity_combo.blockSignals(True)
        self.sensitivity_combo.setCurrentText(
            self.main_window.settings.heuristic_sensitivity.capitalize()
        )
        self.sensitivity_combo.setEnabled(not self._is_setting_locked("heuristic_sensitivity"))
        self.sensitivity_combo.blockSignals(False)

        self.extensions_edit.setText(", ".join(self.main_window.settings.excluded_extensions))
        self.feed_url_edit.setText(self.main_window.settings.definition_update_url)
        self.pubkey_path_edit.setText(self.main_window.settings.definition_public_key_path)

    def _core_definition_store(self) -> DefinitionStore:
        seed = signatures_path()
        store = DefinitionStore(app_data_dir() / "core_definitions.db")
        # Seed a brand-new store once. Never re-import the bundled baseline into
        # an existing store: that would undo an explicit LKG rollback.
        if store.is_empty() and seed.exists():
            store.import_json_baseline(seed)
        return store

    def _refresh_definitions_label(self):
        store = self._core_definition_store()
        core_summary = store.summary()
        summary = self.sig_db.get_summary()
        last_update = self.main_window.settings.last_definition_update or core_summary.get("last_updated")
        updated_str = f" | Last verified: {last_update}" if last_update else ""
        total_sigs = max(
            int(summary["total"]),
            int(core_summary["sha256_count"])
            + int(core_summary["yara_count"])
            + int(core_summary["contextual_count"]),
        )
        self.definitions_info_lbl.setText(
            f"Build: {core_summary['version']} | Total signatures: {total_sigs} "
            f"(Hashes: {summary['hashes'] + summary['known_hashes'] + int(core_summary['sha256_count'])}, "
            f"YARA rules: {max(int(summary['yara_rules']), int(core_summary['yara_count']))}, "
            f"Extensions/Behavioral: {summary['extensions'] + summary['double_extensions'] + summary['behavioral']})"
            f"{updated_str}"
        )

        updater = DefinitionUpdater(store, backup_dir=app_data_dir() / "definitions_lkg")
        self.restore_lkg_btn.setEnabled(updater.has_last_known_good())

        history = store.get_update_history(limit=3)
        if history:
            lines = [
                f"• {h['recorded_at'][:19]} [{h['status']}] {h['from_version']} → {h['to_version']} ({h['details']})"
                for h in history
            ]
            self.def_history_lbl.setText("Recent definition events:\n" + "\n".join(lines))
            self.def_history_lbl.show()
        else:
            self.def_history_lbl.setText("Recent definition events: Local verified baseline active.")
            self.def_history_lbl.show()

    def _on_setting_toggle(self, key: str, checked: bool):
        setattr(self.main_window.settings, key, checked)
        self.main_window.logger.log("INFO", f"Updated setting '{key}' -> {checked}")
        if key == "start_minimized":
            ok, msg = set_startup_enabled(bool(checked))
            if ok:
                self.main_window.logger.log("INFO", msg)
            else:
                self.main_window.logger.log("WARNING", msg)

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

    def _export_support_bundle(self):
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Redacted Support Diagnostics Bundle",
            "sentinel_diagnostics.json",
            "JSON Files (*.json)",
        )
        if not file_path:
            return
        try:
            engine = SentinelEngine.default(definitions_db_path=self._core_definition_store().db_path)
            try:
                settings_snap = {
                    "auto_quarantine": self.main_window.settings.auto_quarantine,
                    "realtime_on_startup": self.main_window.settings.realtime_on_startup,
                    "heuristic_sensitivity": self.main_window.settings.heuristic_sensitivity,
                    "yara_enabled": self.main_window.settings.yara_enabled,
                    "behavioral_enabled": self.main_window.settings.behavioral_enabled,
                    "scan_cache_enabled": self.main_window.settings.scan_cache_enabled,
                    "max_file_size_mb": self.main_window.settings.max_file_size_mb,
                    "excluded_folder_count": len(self.main_window.settings.excluded_folders),
                    "excluded_extensions": self.main_window.settings.excluded_extensions,
                }
                q_count = self.main_window.quarantine.get_count() if hasattr(self.main_window, "quarantine") else 0
                meta = engine.export_support_diagnostics(
                    Path(file_path),
                    settings_snapshot=settings_snap,
                    quarantine_summary={"count": int(q_count)},
                    redact=True,
                )
            finally:
                engine.shutdown()
            self.diag_status_lbl.setText(
                f"Exported redacted diagnostics bundle ({meta['bytes_written']} bytes)."
            )
            self.diag_status_lbl.show()
            QMessageBox.information(
                self,
                "Diagnostics Exported",
                f"Redacted support diagnostics written to:\n{meta['output_path']}",
            )
        except OSError as exc:
            QMessageBox.warning(self, "Diagnostics Export Failed", str(exc))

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
        set_startup_enabled(False)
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

    def _save_definition_sources(self):
        self.main_window.settings.definition_update_url = self.feed_url_edit.text().strip()
        self.main_window.settings.definition_public_key_path = self.pubkey_path_edit.text().strip()

    def _browse_public_key(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Ed25519 Public Key PEM",
            "",
            "PEM Key Files (*.pem *.pub);;All Files (*)",
        )
        if file_path:
            self.pubkey_path_edit.setText(file_path)
            self._save_definition_sources()

    def _set_definition_controls_busy(self, busy: bool):
        self.update_defs_btn.setEnabled(not busy)
        self.install_bundle_btn.setEnabled(not busy)
        if busy:
            self.restore_lkg_btn.setEnabled(False)
            self.update_defs_btn.setText("Updating...")
        else:
            self.update_defs_btn.setText("Check & Update Definitions")

    def _start_definition_worker(
        self,
        *,
        feed_url: str = "",
        bundle_path: str = "",
        restore_lkg: bool = False,
    ):
        if self._def_worker is not None:
            return
        self._save_definition_sources()
        self._set_definition_controls_busy(True)
        self.def_status_lbl.setStyleSheet(f"color: {BLUE}; font-size: 11.5px;")
        self.def_status_lbl.setText("Verifying and updating threat definitions...")
        self.def_status_lbl.show()

        self._def_worker = _DefinitionUpdateWorker(
            feed_url=feed_url,
            bundle_path=bundle_path,
            pubkey_path=self.pubkey_path_edit.text().strip(),
            restore_lkg=restore_lkg,
            definitions_db_path=self._core_definition_store().db_path,
        )
        self._def_worker.finished_update.connect(
            self._on_definition_worker_finished, Qt.ConnectionType.QueuedConnection
        )
        self._def_worker.start()

    def _on_definition_worker_finished(
        self, success: bool, version: str, message: str, status_kind: str
    ):
        if self._def_worker is not None:
            self._def_worker.wait(1000)
            self._def_worker.deleteLater()
            self._def_worker = None

        self._set_definition_controls_busy(False)

        if success:
            store = self._core_definition_store()
            self.sig_db.sync_with_definition_store(store)
            if hasattr(self.main_window, "realtime"):
                self.main_window.realtime.reload_definitions()
                self.main_window.realtime.record_update_result(True)
            else:
                SignatureChecker(self.sig_db).clear_cache()

            self.main_window.settings.mark_definitions_updated()
            self.main_window.logger.log_definitions_updated(version)
            self.def_status_lbl.setStyleSheet(f"color: {MINT}; font-size: 11.5px;")
            self.def_status_lbl.setText(message)
            self.def_status_lbl.show()
            self._refresh_definitions_label()
            status_page = self.main_window.pages.get("status")
            if status_page:
                if hasattr(status_page, "_refresh_stats"):
                    status_page._refresh_stats()
                if hasattr(status_page, "_update_protection_state"):
                    status_page._update_protection_state()
            privacy_page = self.main_window.pages.get("privacy")
            if privacy_page and hasattr(privacy_page, "refresh_data"):
                privacy_page.refresh_data()
        else:
            if hasattr(self.main_window, "realtime"):
                self.main_window.realtime.record_update_result(False, message)
            self.main_window.logger.log("WARNING", f"Definition update failed: {message}")
            self.def_status_lbl.setStyleSheet(f"color: {CORAL}; font-size: 11.5px;")
            self.def_status_lbl.setText(f"Update rejected: {message}")
            self.def_status_lbl.show()
            self._refresh_definitions_label()
            status_page = self.main_window.pages.get("status")
            if status_page and hasattr(status_page, "_update_protection_state"):
                status_page._update_protection_state()

    def _update_definitions(self):
        self._start_definition_worker(feed_url=self.feed_url_edit.text().strip())

    def _install_signed_bundle(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Signed Definition Manifest Bundle",
            "",
            "JSON Manifest (*.json);;All Files (*)",
        )
        if not file_path:
            return
        self._start_definition_worker(bundle_path=file_path)

    def _restore_lkg_definitions(self):
        reply = QMessageBox.question(
            self,
            "Restore Previous Definitions",
            "Restore the last-known-good threat definitions snapshot?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._start_definition_worker(restore_lkg=True)

