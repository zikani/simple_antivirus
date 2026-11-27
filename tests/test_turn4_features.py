"""Verification tests for window framing, animated sidebar, enlarged icons, and General/Advanced Settings."""

from __future__ import annotations

from pathlib import Path

from PyQt5.QtCore import QSize, Qt
from PyQt5.QtTest import QTest

from sentinel.core.models import ThreatType
from sentinel.core.settings import SettingsStore
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker
from sentinel.ui.main_window import SIDEBAR_COLLAPSED, SIDEBAR_EXPANDED
from sentinel.ui.widgets.common import ModuleCard, QuickCard
from sentinel.ui.widgets.status_ring import StatusRing


def test_main_window_has_no_os_titlebar_and_is_not_frameless(main_window):
    flags = main_window.windowFlags()
    assert not bool(flags & Qt.FramelessWindowHint)
    assert not bool(flags & Qt.WindowTitleHint)
    assert bool(flags & Qt.CustomizeWindowHint)
    assert not main_window.windowIcon().isNull()
    assert main_window.window_bar.min_btn is not None
    assert main_window.window_bar.max_btn is not None
    assert main_window.window_bar.close_btn is not None
    main_window.window_bar._toggle_maximize()
    assert main_window.isMaximized()
    main_window.window_bar._toggle_maximize()
    assert not main_window.isMaximized()


def test_sidebar_animated_collapse_and_expand(main_window):
    assert main_window.sidebar_collapsed is False
    assert main_window.sidebar.width() == SIDEBAR_EXPANDED

    main_window._toggle_sidebar()
    assert main_window.sidebar_collapsed is True
    assert main_window.brand_name_lbl.isHidden()
    assert main_window.oss_card.isHidden()
    assert main_window.nav_buttons["status"].property("collapsed") is True

    # Wait for 220ms animation to settle
    QTest.qWait(320)
    assert main_window.sidebar.width() == SIDEBAR_COLLAPSED

    main_window._toggle_sidebar()
    assert main_window.sidebar_collapsed is False
    QTest.qWait(320)
    assert main_window.sidebar.width() == SIDEBAR_EXPANDED
    assert not main_window.brand_name_lbl.isHidden()
    assert not main_window.oss_card.isHidden()
    assert main_window.nav_buttons["status"].text() == "Status"


def test_enlarged_icons_across_ui(main_window, status_page):
    assert main_window.nav_buttons["status"].iconSize() == QSize(28, 28)
    assert main_window.toggle_btn.iconSize() == QSize(28, 28)

    ring = status_page.ring
    assert isinstance(ring, StatusRing)
    assert ring.minimumWidth() >= 196
    assert ring.icon_lbl.pixmap() is not None
    assert not ring.icon_lbl.pixmap().isNull()

    quick_cards = status_page.findChildren(QuickCard)
    assert len(quick_cards) == 4

    module_cards = status_page.findChildren(ModuleCard)
    assert len(module_cards) == 6
    assert module_cards[0].icon.width() >= 44


def test_general_and_advanced_settings_ui_and_persistence(settings_page, tmp_path):
    s = settings_page.main_window.settings
    assert isinstance(s, SettingsStore)

    # General toggles present & wired
    for key in (
        "auto_quarantine",
        "realtime_on_startup",
        "start_minimized",
        "minimize_to_tray",
        "notifications",
    ):
        assert key in settings_page.toggles

    # Advanced toggles & widgets present & wired
    for key in ("scan_large_files", "yara_enabled", "behavioral_enabled", "scan_cache_enabled", "local_diagnostics"):
        assert key in settings_page.toggles

    settings_page.toggles["start_minimized"].setChecked(True)
    assert s.start_minimized is True

    settings_page.max_size_spin.setValue(250)
    assert s.max_file_size_mb == 250

    settings_page.sensitivity_combo.setCurrentText("High")
    assert s.heuristic_sensitivity == "high"

    settings_page.extensions_edit.setText("iso, .VMDK, log")
    settings_page._save_excluded_extensions()
    assert s.excluded_extensions == [".iso", ".vmdk", ".log"]

    # Export / reset / import cycle
    backup = tmp_path / "exported.json"
    s.export_to(backup)
    s.reset_defaults()
    settings_page.refresh_data()
    assert s.max_file_size_mb == 100
    assert s.heuristic_sensitivity == "medium"
    assert s.start_minimized is False

    s.import_from(backup)
    settings_page.refresh_data()
    assert s.max_file_size_mb == 250
    assert s.heuristic_sensitivity == "high"
    assert s.excluded_extensions == [".iso", ".vmdk", ".log"]


def test_heuristic_sensitivity_and_yara_flags(tmp_path):
    db_path = tmp_path / "sigs.db"
    db = SignatureDatabase(db_path)
    checker = SignatureChecker(db)
    try:
        # File containing YARA test string (EICAR or API calls)
        yara_target = tmp_path / "api_probe.txt"
        yara_target.write_text("CreateRemoteThread WriteProcessMemory VirtualAlloc")

        t_on, _ = checker.classify_threat(yara_target, use_cache=False, yara_enabled=True)
        assert t_on == ThreatType.KNOWN

        t_off, _ = checker.classify_threat(yara_target, use_cache=False, yara_enabled=False)
        assert t_off is None

        # Heuristic sensitivity scaling in a 'Downloads' folder
        dl = tmp_path / "Downloads"
        dl.mkdir()
        exe_200kb = dl / "installer.exe"
        exe_200kb.write_bytes(b"A" * (200 * 1024))

        t_med, _ = checker.classify_threat(exe_200kb, use_cache=False, heuristic_sensitivity="medium")
        assert t_med is None

        t_high, _ = checker.classify_threat(exe_200kb, use_cache=False, heuristic_sensitivity="high")
        assert t_high == ThreatType.HEURISTIC
    finally:
        db.close()
