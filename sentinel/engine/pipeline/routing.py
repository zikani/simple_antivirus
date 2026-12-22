"""Detector capability routing helpers and prefetch envelope dataclass.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sentinel.engine.detection.base import Detector, FileContext
from sentinel.engine.models import DetectorCapability
from sentinel.engine.scanning.file_reader import FileSnapshot
from sentinel.engine.scanning.traversal import DiscoveredItem

def _detector_id_for(detector: Detector) -> str:
    return str(getattr(detector, "detector_id", None) or getattr(detector, "name", "unknown"))


def _detector_capabilities_for(detector: Detector) -> tuple[str, ...]:
    raw = getattr(detector, "capabilities", ()) or ()
    return tuple(str(c) for c in raw)


_DOC_EXTENSIONS = frozenset({
    ".pdf", ".doc", ".docx", ".docm", ".dotm", ".xls", ".xlsx", ".xlsm",
    ".ppt", ".pptx", ".pptm", ".rtf", ".one", ".onetoc2",
})
_SCRIPT_EXTENSIONS = frozenset({
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js",
    ".jse", ".py", ".sh", ".bash", ".hta", ".wsf", ".wsh", ".html", ".htm", ".svg", ".xml",
})
_SPECIALIZED_STATIC_CAPS = frozenset({
    DetectorCapability.STATIC_PE.value,
    DetectorCapability.STATIC_ELF.value,
    DetectorCapability.STATIC_DOCUMENT.value,
    DetectorCapability.STATIC_SCRIPT.value,
})


def _detector_applies(detector: Detector, context: FileContext) -> bool:
    """Magic-byte & structural short-circuiting so specialized parsers skip irrelevant formats."""
    caps = _detector_capabilities_for(detector)
    if not caps or not set(caps).issubset(_SPECIALIZED_STATIC_CAPS):
        return True
    ext = context.path.suffix.lower() if context.path else ""
    hdr = context.header or b""
    ftype = context.file_type
    if DetectorCapability.STATIC_PE.value in caps:
        return ftype in ("pe_executable", "mz_binary") or hdr.startswith(b"MZ")
    if DetectorCapability.STATIC_ELF.value in caps:
        return ftype == "elf_binary" or hdr.startswith(b"\x7fELF")
    if DetectorCapability.STATIC_DOCUMENT.value in caps:
        return (
            ftype in ("pdf_document", "ole_compound", "onenote_package", "zip_archive")
            or hdr.lstrip().startswith((b"%PDF-", b"{\\rtf"))
            or ext in _DOC_EXTENSIONS
        )
    if DetectorCapability.STATIC_SCRIPT.value in caps:
        return (
            ftype in ("script", "text")
            or hdr.startswith(b"#!")
            or ext in _SCRIPT_EXTENSIONS
        )
    return True


@dataclass(frozen=True)
class _PrefetchedItem:
    item: DiscoveredItem
    snap: Optional[FileSnapshot]
    io_error: Optional[str]
    started_at: float

