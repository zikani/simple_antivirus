"""Pytest configuration and fixtures."""

import tempfile
from pathlib import Path
from typing import Generator

import pytest

from sentinel.core.realtime import RealTimeProtection
from sentinel.core.signature_db import SignatureDatabase
from sentinel.core.signatures import SignatureChecker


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
    protection = RealTimeProtection()
    yield protection
    if protection.is_enabled():
        protection.disable()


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
