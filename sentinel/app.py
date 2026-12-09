"""Application bootstrap for Sentinel."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from sentinel.utils.headless_display import ensure_display
from sentinel.utils.paths import assets_dir


def parse_launch_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse desktop launch flags without rejecting Qt platform flags."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "--tray",
        "--minimized",
        "--background",
        "--startup",
        dest="tray",
        action="store_true",
        default=False,
        help="Start Sentinel hidden in the system tray running in the background.",
    )
    args, _unknown = parser.parse_known_args(list(argv) if argv is not None else sys.argv[1:])
    return args


def _load_app_icon():
    from PyQt6.QtGui import QIcon

    icon = QIcon()
    icons_dir = assets_dir() / "icons"
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        candidate = icons_dir / f"sentinel_{size}.png"
        if candidate.exists():
            icon.addFile(str(candidate))
    return icon


def create_app():
    from PyQt6.QtGui import QFont
    from PyQt6.QtWidgets import QApplication

    QFont.insertSubstitutions(
        "Century Gothic",
        ["Noto Sans", "Segoe UI", "Liberation Sans", "DejaVu Sans"],
    )
    QFont.insertSubstitutions("Segoe UI", ["Noto Sans", "Liberation Sans", "DejaVu Sans"])
    QFont.insertSubstitutions("Consolas", ["JetBrains Mono", "DejaVu Sans Mono", "Liberation Mono"])

    app = QApplication(sys.argv[:1])
    app.setApplicationName("Sentinel")
    app.setOrganizationName("Sentinel Security")
    app.setFont(QFont("Segoe UI", 10))
    app_icon = _load_app_icon()
    if not app_icon.isNull():
        app.setWindowIcon(app_icon)
    return app


def apply_launch_window_mode(
    window,
    *,
    start_in_tray: bool,
    tray_available: bool | None = None,
    tray_visible: bool | None = None,
) -> str:
    """Apply initial window visibility (hidden in tray vs visible) and return chosen mode."""
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QApplication, QSystemTrayIcon

    is_avail = QSystemTrayIcon.isSystemTrayAvailable() if tray_available is None else bool(tray_available)
    if is_avail and hasattr(window, "ensure_tray_visible"):
        is_vis = bool(window.ensure_tray_visible()) if tray_visible is None else bool(tray_visible)
    else:
        is_vis = (
            bool(window.tray_icon.isVisible())
            if tray_visible is None and hasattr(window, "tray_icon")
            else bool(tray_visible)
        )

    app = QApplication.instance()
    if app is not None and (start_in_tray or window.settings.minimize_to_tray or (is_avail and is_vis)):
        app.setQuitOnLastWindowClosed(False)

    if start_in_tray:
        # Keep the main window completely hidden in the background without activating
        # or flashing a window frame on OS login, even if the systray host loads slowly.
        window.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        window._hide_window()
        if not (is_avail and is_vis) and hasattr(window, "start_tray_visibility_watch"):
            window.start_tray_visibility_watch()
        return "tray"

    window.show()
    return "window"


def main(argv: Sequence[str] | None = None):
    args = parse_launch_args(argv)
    virtual_display = ensure_display()
    from sentinel.core.startup import is_startup_enabled, set_startup_enabled
    from sentinel.ui.main_window import MainWindow

    app = create_app()
    window = MainWindow()
    if virtual_display:
        window.resize(1220, 780)
    if window.settings.start_minimized and not is_startup_enabled():
        set_startup_enabled(True)
    start_in_tray = bool(args.tray or window.settings.start_minimized)
    apply_launch_window_mode(window, start_in_tray=start_in_tray)
    sys.exit(app.exec())
