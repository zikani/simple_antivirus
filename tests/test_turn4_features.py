"""Verification tests for window framing, animated sidebar, enlarged icons, and General/Advanced Settings."""

from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QAbstractAnimation, QPoint, QSize, Qt
from PyQt6.QtTest import QTest

from sentinel.core.models import LogEntry, ThreatType
from sentinel.core.performance import PerformanceMonitor
from sentinel.core.settings import SettingsStore
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker
from sentinel.ui.main_window import SIDEBAR_COLLAPSED, SIDEBAR_EXPANDED
from sentinel.ui.widgets.common import ModuleCard, QuickCard
from sentinel.ui.widgets.status_ring import StatusRing
from sentinel.ui.widgets.toggle_switch import ToggleSwitch


def _wait_for_sidebar_animation(
    main_window, expected_width: int, timeout_seconds: float = 2.0
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        QTest.qWait(25)
        animation = main_window._sidebar_anim
        if main_window.sidebar.width() != expected_width:
            continue
        if animation is None or animation.state() == QAbstractAnimation.State.Stopped:
            QTest.qWait(25)
            if main_window.sidebar.width() == expected_width:
                return
    raise AssertionError(f"Sidebar width did not settle at {expected_width}")


def test_main_window_has_no_os_titlebar_and_is_not_frameless(main_window):
    flags = main_window.windowFlags()
    assert not bool(flags & Qt.WindowType.FramelessWindowHint)
    assert not bool(flags & Qt.WindowType.WindowTitleHint)
    assert bool(flags & Qt.WindowType.CustomizeWindowHint)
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

    # Wait for the 220ms animation and any deferred layout update to settle
    _wait_for_sidebar_animation(main_window, SIDEBAR_COLLAPSED)
    assert main_window.sidebar.width() == SIDEBAR_COLLAPSED

    main_window._toggle_sidebar()
    assert main_window.sidebar_collapsed is False
    _wait_for_sidebar_animation(main_window, SIDEBAR_EXPANDED)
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


def test_modern_ui_buttons_cards_and_sidebar(main_window, status_page):
    assert status_page.scan_btn.minimumHeight() >= 52
    assert status_page.scan_btn.minimumWidth() >= 220
    assert status_page.schedule_btn.minimumHeight() >= 48
    assert status_page.schedule_btn.minimumWidth() >= 220
    assert not status_page.schedule_btn.icon().isNull()

    module_cards = status_page.findChildren(ModuleCard)
    assert all(card.testAttribute(Qt.WidgetAttribute.WA_StyledBackground) for card in module_cards)
    assert module_cards[0].property("active") is True
    module_cards[0].set_checked(False)
    assert module_cards[0].property("active") is False
    module_cards[0].set_checked(True)

    main_window._navigate_to("scans")
    assert main_window.nav_buttons["scans"].isChecked() is True
    assert not main_window.nav_buttons["scans"].icon().isNull()
    main_window._navigate_to("status")
    assert main_window.nav_buttons["status"].isChecked() is True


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


def test_performance_monitor_non_blocking_health():
    monitor = PerformanceMonitor()
    started = time.perf_counter()
    health = monitor.get_system_health()
    elapsed = time.perf_counter() - started
    assert elapsed < 0.25
    assert health.health_status in ("Good", "Fair", "Poor")


def test_status_page_log_list_bounded(status_page):
    status_page.log_list.clear()
    now = datetime.now()
    for i in range(175):
        status_page._on_log_added_ui(
            LogEntry(id=i, time_str="12:00:00", tag="INFO", message=f"Event #{i}", created_at=now)
        )
    assert status_page.log_list.count() == 150


def test_privacy_page_async_trace_scan(main_window):
    main_window._navigate_to("privacy")
    privacy_page = main_window.pages["privacy"]
    privacy_page._scan_traces()
    for _ in range(40):
        if privacy_page._trace_worker is None:
            break
        QTest.qWait(50)
    assert privacy_page._trace_worker is None
    assert privacy_page._cleanup_size_labels["temp_files"].text() != "Scanning..."


def test_toggle_switch_click_and_animation(qapp):
    toggle = ToggleSwitch(checked=False)
    toggle.show()
    assert toggle._knob_x == 3.0

    # Clicking anywhere on the 38x22 pill (including right half) must toggle and animate
    QTest.mouseClick(toggle, Qt.MouseButton.LeftButton, pos=QPoint(30, 11))
    assert toggle.isChecked() is True
    QTest.qWait(220)
    assert abs(toggle._knob_x - 19.0) < 0.2

    # Programmatic update even with blockSignals(True) must also animate/sync knob
    toggle.blockSignals(True)
    toggle.setChecked(False)
    toggle.blockSignals(False)
    QTest.qWait(220)
    assert abs(toggle._knob_x - 3.0) < 0.2
    toggle.close()


def test_status_ring_animations(qapp):
    ring = StatusRing()
    ring.show()
    QTest.qWait(40)
    orbit_before = ring._orbit_angle
    QTest.qWait(100)
    assert ring._orbit_angle != orbit_before

    ring.set_progress(40.0)
    QTest.qWait(320)
    assert abs(ring._progress - 40.0) < 0.5

    ring.start_sweep()
    assert ring.sweep_timer.isActive()
    sweep_before = ring._sweep_angle
    QTest.qWait(80)
    assert ring._sweep_angle != sweep_before

    ring.stop_animations()
    assert not ring.sweep_timer.isActive()
    assert not ring._idle_timer.isActive()
    ring.close()


def test_settings_page_definition_update_and_lkg_restore(settings_page, tmp_path):
    import hashlib
    import json
    from datetime import datetime, timedelta, timezone
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sentinel.engine.intelligence.manifest import DefinitionManifest

    # Persist feed URL & PEM key via SettingsPage widgets
    priv = Ed25519PrivateKey.generate()
    pub_pem = tmp_path / "trusted.pem"
    pub_pem.write_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    settings_page.pubkey_path_edit.setText(str(pub_pem))
    settings_page._save_definition_sources()
    assert settings_page.main_window.settings.definition_public_key_path == str(pub_pem)

    # Create a signed v2.5.0 manifest bundle and apply via worker
    now = datetime.now(timezone.utc)
    manifest = DefinitionManifest(
        version="2.5.0",
        created_at=(now - timedelta(minutes=5)).isoformat(),
        expires_at=(now + timedelta(days=7)).isoformat(),
        payload_sha256="",
        entries=[
            {
                "sha256": hashlib.sha256(b"ui-bundle-test-sample").hexdigest(),
                "category": "trojan",
                "family": "UIBundleTest",
                "source": "Sentinel QA",
                "identifier": "UI-001",
                "version": "2.5.0",
                "review_status": "verified",
            }
        ],
    ).sign_ed25519(priv)
    bundle_path = tmp_path / "ui_bundle.json"
    bundle_path.write_text(json.dumps(manifest.to_dict()), encoding="utf-8")

    settings_page._start_definition_worker(bundle_path=str(bundle_path))
    for _ in range(160):
        if settings_page._def_worker is None:
            break
        QTest.qWait(50)

    assert settings_page._def_worker is None
    assert not settings_page.def_status_lbl.text().startswith("Update rejected:"), (
        settings_page.def_status_lbl.text()
    )
    assert "2.5.0" in settings_page.definitions_info_lbl.text()
    assert settings_page.restore_lkg_btn.isEnabled()

    # Restore previous (LKG) snapshot
    settings_page._start_definition_worker(restore_lkg=True)
    for _ in range(160):
        if settings_page._def_worker is None:
            break
        QTest.qWait(50)

    assert settings_page._def_worker is None
    assert not settings_page.def_status_lbl.text().startswith("Update rejected:"), (
        settings_page.def_status_lbl.text()
    )
    assert settings_page.sig_db.version != "2.5.0"


