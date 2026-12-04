"""Application bootstrap for Sentinel."""

from pathlib import Path
import sys

from sentinel.utils.headless_display import ensure_display
from sentinel.utils.paths import assets_dir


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

    QFont.insertSubstitutions("Century Gothic", ["Noto Sans", "Segoe UI", "Liberation Sans", "DejaVu Sans"])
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


def main():
    virtual_display = ensure_display()
    from PyQt6.QtWidgets import QSystemTrayIcon
    from sentinel.ui.main_window import MainWindow

    app = create_app()
    window = MainWindow()
    if virtual_display:
        window.resize(1220, 780)
    if window.settings.start_minimized and QSystemTrayIcon.isSystemTrayAvailable() and window.tray_icon.isVisible():
        window._hide_window()
    else:
        window.show()
    sys.exit(app.exec())
