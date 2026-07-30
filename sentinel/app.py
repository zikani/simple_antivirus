"""Application bootstrap for Sentinel."""

import sys

from PyQt5.QtWidgets import QApplication

from sentinel.ui.main_window import MainWindow


def create_app():
    app = QApplication(sys.argv)
    app.setApplicationName("Sentinel")
    app.setOrganizationName("Sentinel Security")
    return app


def main():
    app = create_app()
    window = MainWindow()
    window.show()
    sys.exit(app.exec_())
