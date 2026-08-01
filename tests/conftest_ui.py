"""Pytest configuration for UI tests."""

import sys
from pathlib import Path

import pytest
from PyQt5.QtWidgets import QApplication

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))


@pytest.fixture(scope="session")
def qapp():
    """Create QApplication for UI tests."""
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app
    app.quit()


@pytest.fixture
def main_window(qapp):
    """Create main window for UI tests."""
    from sentinel.app import create_app
    window = create_app()
    window.show()
    yield window
    window.close()


@pytest.fixture
def scans_page(main_window):
    """Get scans page from main window."""
    from sentinel.ui.pages.scans_page import ScansPage
    # Navigate to scans page
    main_window._navigate_to_page("scans")
    # Get the scans page widget
    scans_page = main_window.pages.get("scans")
    yield scans_page


@pytest.fixture
def status_page(main_window):
    """Get status page from main window."""
    # Navigate to status page
    main_window._navigate_to_page("status")
    # Get the status page widget
    status_page = main_window.pages.get("status")
    yield status_page


@pytest.fixture
def settings_page(main_window):
    """Get settings page from main window."""
    # Navigate to settings page
    main_window._navigate_to_page("settings")
    # Get the settings page widget
    settings_page = main_window.pages.get("settings")
    yield settings_page
