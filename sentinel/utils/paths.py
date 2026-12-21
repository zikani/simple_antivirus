"""Application path helpers."""

import os
import sys
import tempfile
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running from a compiled (Nuitka) or frozen bundle."""
    return bool(
        getattr(sys, "frozen", False)
        or hasattr(sys, "_MEIPASS")
        or "__compiled__" in globals()
    )


def _has_bundled_resources(candidate: Path) -> bool:
    return (
        (candidate / "data" / "signatures.json").exists()
        or (candidate / "config" / "default_config.json").exists()
        or (candidate / "assets" / "png").is_dir()
        or (candidate / "assets" / "icons").is_dir()
        or (candidate / "assets" / "manifest.json").exists()
        or (candidate / "assets").is_dir()
    )


def _has_icon_assets(assets_candidate: Path) -> bool:
    return (
        (assets_candidate / "png").is_dir()
        or (assets_candidate / "icons").is_dir()
        or (assets_candidate / "manifest.json").exists()
    )


def _candidate_resource_roots() -> list[Path]:
    candidates: list[Path] = []
    override = os.environ.get("SENTINEL_RESOURCE_ROOT", "").strip()
    if override:
        candidates.append(Path(override).expanduser().resolve())

    if hasattr(sys, "_MEIPASS"):
        candidates.append(Path(getattr(sys, "_MEIPASS")).resolve())

    compiled_info = globals().get("__compiled__")
    if compiled_info is not None:
        containing_dir = getattr(compiled_info, "containing_dir", None)
        if containing_dir:
            candidates.append(Path(containing_dir).resolve())

    if is_frozen():
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir)
        candidates.append(exe_dir / "_internal")
        if sys.argv and sys.argv[0]:
            try:
                candidates.append(Path(sys.argv[0]).resolve().parent)
            except OSError:
                pass
        candidates.append(Path(__file__).resolve().parent.parent.parent)
    else:
        candidates.append(Path(__file__).resolve().parent.parent.parent)

    deduped: list[Path] = []
    for path in candidates:
        if path not in deduped:
            deduped.append(path)
    return deduped


def project_root() -> Path:
    candidates = _candidate_resource_roots()
    for candidate in candidates:
        if _has_bundled_resources(candidate):
            return candidate
    return candidates[0]


def assets_dir() -> Path:
    for candidate in _candidate_resource_roots():
        asset_root = candidate / "assets"
        if _has_icon_assets(asset_root):
            return asset_root
    return project_root() / "assets"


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
