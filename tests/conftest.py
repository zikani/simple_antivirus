"""Pytest configuration and fixtures."""

import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Generator

import pytest
from PyQt6.QtWidgets import QApplication

from sentinel.core.realtime import RealTimeProtection
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))


@pytest.fixture(scope="session", autouse=True)
def isolated_sentinel_appdata() -> Generator[Path, None, None]:
    """Isolate Sentinel app_data_dir during tests so real user data isn't modified."""
    prev_appdata = os.environ.get("APPDATA")
    prev_xdg = os.environ.get("XDG_CONFIG_HOME")
    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_pytest_appdata_"))
    os.environ["APPDATA"] = str(tmp_dir)
    os.environ["XDG_CONFIG_HOME"] = str(tmp_dir / "xdg_config")
    try:
        yield tmp_dir
    finally:
        try:
            from sentinel.engine.scanning.cache import reset_shared_scan_cache
            reset_shared_scan_cache()
        except Exception:
            pass
        if prev_appdata is None:
            os.environ.pop("APPDATA", None)
        else:
            os.environ["APPDATA"] = prev_appdata
        if prev_xdg is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = prev_xdg
        shutil.rmtree(tmp_dir, ignore_errors=True)


@pytest.fixture
def temp_db_path() -> Generator[Path, None, None]:
    """Create a temporary database path for testing."""
    import uuid
    db_path = Path(tempfile.gettempdir()) / f"test_signatures_{uuid.uuid4()}.db"
    yield db_path
    # Cleanup
    if db_path.exists():
        try:
            db_path.unlink()
        except PermissionError:
            pass  # File might still be locked


@pytest.fixture
def signature_db(temp_db_path: Path) -> Generator[SignatureDatabase, None, None]:
    """Create a signature database for testing."""
    db = SignatureDatabase(temp_db_path)
    yield db
    db.close()


@pytest.fixture
def signature_checker(signature_db: SignatureDatabase) -> SignatureChecker:
    """Create a signature checker for testing."""
    return SignatureChecker(signature_db)


@pytest.fixture
def protection() -> Generator[RealTimeProtection, None, None]:
    """Create a real-time protection instance for testing."""
    import gc
    protection = RealTimeProtection()
    yield protection
    if protection.is_enabled():
        protection.disable()
    engine = getattr(protection, "_engine", None)
    if engine is not None and hasattr(engine, "shutdown"):
        try:
            engine.shutdown()
        except Exception:
            pass
    gc.collect()


@pytest.fixture
def temp_file_dir() -> Generator[Path, None, None]:
    """Create a temporary directory for test files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def eicar_file(temp_file_dir: Path) -> Path:
    """Create an EICAR test file."""
    from sentinel.core.constants import EICAR_STRING
    eicar_path = temp_file_dir / "eicar.com"
    eicar_path.write_bytes(EICAR_STRING)
    return eicar_path


@pytest.fixture
def clean_file(temp_file_dir: Path) -> Path:
    """Create a clean test file."""
    clean_path = temp_file_dir / "clean.txt"
    clean_path.write_text("This is a clean file.")
    return clean_file


# UI fixtures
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
    from sentinel.ui.main_window import MainWindow
    window = MainWindow()
    window.realtime.disable()
    window.show()
    yield window
    window._force_quit = True
    window.realtime.disable()
    if hasattr(window, "scheduler") and window.scheduler._timer.isActive():
        window.scheduler._timer.stop()
    if hasattr(window, "_shutdown_background_workers"):
        window._shutdown_background_workers()
    window.tray_icon.hide()
    window.close()
    window.deleteLater()
    qapp.processEvents()


@pytest.fixture
def scans_page(main_window):
    """Get scans page from main window."""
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
