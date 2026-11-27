"""Application bootstrap for Sentinel."""

import sys

from sentinel.utils.headless_display import ensure_display


def create_app():
    from PyQt5.QtWidgets import QApplication

    app = QApplication(sys.argv[:1])
    app.setApplicationName("Sentinel")
    app.setOrganizationName("Sentinel Security")
    return app


def main():
    virtual_display = ensure_display()
    from sentinel.ui.main_window import MainWindow

    app = create_app()
    window = MainWindow()
    if virtual_display:
        window.showMaximized()
    else:
        window.show()
    sys.exit(app.exec_())
