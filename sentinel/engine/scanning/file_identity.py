"""Content-based file-type identification using magic bytes and structure."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

SCRIPT_EXTENSIONS = frozenset({".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".sh", ".hta", ".wsf"})


def identify_file_type(header: bytes, file_path: Optional[Path] = None) -> str:
    """
    Identify a file's content type from its leading bytes rather than trusting its extension.
    """
    if not header:
        return "empty"

    if header.startswith(b"MZ"):
        if len(header) >= 64:
            pe_offset = int.from_bytes(header[60:64], "little", signed=False)
            if pe_offset + 4 <= len(header) and header[pe_offset : pe_offset + 4] == b"PE\x00\x00":
                return "pe_executable"
        return "mz_binary"

    if header.startswith(b"\x7fELF"):
        return "elf_binary"

    if header[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ):
        return "macho_binary"

    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip_archive"

    if header.startswith(b"\x1f\x8b"):
        return "gzip_archive"

    if header.startswith(b"Rar!\x1a\x07"):
        return "rar_archive"

    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z_archive"

    if header.startswith(b"%PDF-"):
        return "pdf_document"

    if header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole_compound"

    if header.startswith(b"#!"):
        return "script"

    # Printable UTF-8 / ASCII text heuristics
    sample = header[:2048]
    if b"\x00" not in sample:
        try:
            decoded = sample.decode("utf-8")
            ext = file_path.suffix.lower() if file_path else ""
            lowered = decoded.lower()
            if ext in SCRIPT_EXTENSIONS or any(
                tok in lowered
                for tok in (
                    "powershell",
                    "wscript.shell",
                    "@echo off",
                    "invoke-expression",
                    "import ",
                    "function ",
                )
            ):
                return "script"
            return "text"
        except UnicodeDecodeError:
            pass

    return "binary"
