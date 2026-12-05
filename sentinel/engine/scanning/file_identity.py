"""Content-based file-type identification using magic bytes and structure."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional

SCRIPT_EXTENSIONS = frozenset({".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".sh", ".hta", ".wsf"})

_SQLITE_INT64_MIN = -(1 << 63)
_SQLITE_INT64_MAX = (1 << 63) - 1
_UINT64_SPAN = 1 << 64


def normalize_sqlite_int64(value: int) -> int:
    """
    Normalize an arbitrary filesystem integer (such as Windows uint64/128-bit NTFS/ReFS
    st_ino or st_dev) into a deterministic signed 64-bit integer accepted by SQLite INTEGER.

    - Values already within [-2^63, 2^63 - 1] are returned unchanged.
    - Unsigned 64-bit values in [2^63, 2^64 - 1] map via two's-complement bijection.
    - Values outside 64 bits (>= 2^64 or < -2^63) are deterministically folded via
      an 8-byte keyed BLAKE2b digest interpreted as a signed 64-bit integer.
    """
    raw = int(value)
    if _SQLITE_INT64_MIN <= raw <= _SQLITE_INT64_MAX:
        return raw
    if 0 <= raw < _UINT64_SPAN:
        return raw - _UINT64_SPAN
    digest = hashlib.blake2b(f"sqlite_int64:{raw}".encode("ascii"), digest_size=8).digest()
    return int.from_bytes(digest, "little", signed=True)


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

    if header.startswith(b"\xfd7zXZ\x00"):
        return "xz_archive"

    if header.startswith(b"BZh"):
        return "bzip2_archive"

    if len(header) >= 265 and header[257:262] == b"ustar":
        return "tar_archive"

    if header.startswith(b"MSCF\x00\x00\x00\x00"):
        return "cab_archive"

    if header.startswith(b"Rar!\x1a\x07"):
        return "rar_archive"

    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z_archive"

    if header.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"):
        return "onenote_package"

    if header.startswith(b"%PDF-"):
        return "pdf_document"

    if header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole_compound"

    if header.startswith(b"ITSF"):
        return "chm_help"

    if header.startswith(b"!<arch>\n"):
        return "deb_package"

    if header.startswith(b"\xed\xab\xee\xdb"):
        return "rpm_package"

    if header.startswith(b"\x60\xea"):
        return "arj_archive"

    if header.startswith(b"ALZ\x01"):
        return "alz_archive"

    if header.startswith(b"EGGA"):
        return "egg_archive"

    if len(header) >= 14 and header[7:14] == b"**ACE**":
        return "ace_archive"

    if len(header) >= 7 and header[2:5] in (b"-lh", b"-lz") and header[6:7] == b"-":
        return "lzh_archive"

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
