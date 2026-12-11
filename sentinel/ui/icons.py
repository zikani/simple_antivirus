"""Compiled-safe UI icon loader resolving Sentinel's generated icon assets at runtime."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from PyQt6.QtGui import QIcon, QPixmap

from sentinel.utils.paths import _candidate_resource_roots, assets_dir

_FALLBACK_SIZES: tuple[int, ...] = (64, 48, 32, 24, 20, 16, 96, 128, 256)


def _iter_asset_roots() -> Iterable[Path]:
    seen: list[Path] = []
    primary = assets_dir()
    for candidate in [primary, *(root / "assets" for root in _candidate_resource_roots())]:
        if candidate not in seen and candidate.is_dir():
            seen.append(candidate)
            yield candidate


def icon_path(name: str, color: str = "text", size: int = 24) -> Path:
    """Return the resolved icon path (preferring PNG rasters, falling back to SVG)."""
    size_candidates = [int(size)] + [s for s in _FALLBACK_SIZES if s != int(size)]
    for root in _iter_asset_roots():
        for sz in size_candidates:
            png_candidate = root / "png" / color / str(sz) / f"{name}.png"
            if png_candidate.is_file():
                return png_candidate
        svg_candidate = root / "svg" / color / f"{name}.svg"
        if svg_candidate.is_file():
            return svg_candidate

    raise FileNotFoundError(
        f"No generated icon for name={name!r} color={color!r} size={size}. "
        f"Checked assets directory: {assets_dir()}"
    )


def get_icon(name: str, color: str = "text", size: int = 24) -> QIcon:
    """Load a QIcon from Sentinel's bundled icon assets."""
    return QIcon(str(icon_path(name, color, size)))


def get_pixmap(name: str, color: str = "text", size: int = 24) -> QPixmap:
    """Load a QPixmap from Sentinel's bundled icon assets."""
    return QPixmap(str(icon_path(name, color, size)))


def load_app_icon() -> QIcon:
    """Load the multi-resolution Sentinel application/window icon."""
    icon = QIcon()
    for root in _iter_asset_roots():
        icons_dir = root / "icons"
        for size in (16, 24, 32, 48, 64, 128, 256, 512):
            candidate = icons_dir / f"sentinel_{size}.png"
            if candidate.is_file():
                icon.addFile(str(candidate))
        if not icon.isNull():
            return icon
        ico_candidate = icons_dir / "sentinel.ico"
        if ico_candidate.is_file():
            ico_icon = QIcon(str(ico_candidate))
            if not ico_icon.isNull():
                return ico_icon
    try:
        return get_icon("shield_check", "mint", 64)
    except FileNotFoundError:
        return icon
