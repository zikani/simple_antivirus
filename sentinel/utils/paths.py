"""Application path helpers."""

import os
import tempfile
from pathlib import Path


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def app_data_dir() -> Path:
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = Path(base) / "Sentinel"
    path.mkdir(parents=True, exist_ok=True)
    return path


def config_path() -> Path:
    return app_data_dir() / "config.json"


def database_path() -> Path:
    return app_data_dir() / "sentinel.db"


def quarantine_dir() -> Path:
    path = app_data_dir() / "quarantine"
    path.mkdir(parents=True, exist_ok=True)
    return path


def signatures_path() -> Path:
    return project_root() / "data" / "signatures.json"


def default_config_path() -> Path:
    return project_root() / "config" / "default_config.json"


def quick_scan_roots() -> list[Path]:
    home = Path.home()
    temp_dir = Path(os.environ.get("TEMP") or tempfile.gettempdir())
    candidates = [
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
        home / "AppData" / "Local" / "Temp",
        temp_dir,
    ]
    roots: list[Path] = []
    for p in candidates:
        if p.exists() and p not in roots:
            roots.append(p)
    return roots


def full_scan_roots() -> list[Path]:
    roots = quick_scan_roots()
    for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
        drive = Path(f"{letter}:\\")
        if drive.exists() and drive not in roots:
            roots.append(drive)
    return roots
