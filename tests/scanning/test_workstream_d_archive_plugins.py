"""Tests for Workstream D modular archive & container plugins and unified recursive budgets."""

from __future__ import annotations

import glob
import io
import lzma
import struct
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

from sentinel.core.constants import EICAR_STRING
from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import FileOutcome, InspectionCompleteness, Verdict
from sentinel.engine.scanning.archive import (
    EntryOutcomeStatus,
    ResourceBudget,
    create_default_archive_registry,
)


def _build_minimal_cab(member_name: str, payload: bytes, *, mszip: bool = False, comp_type_override: int | None = None) -> bytes:
    """Construct a valid minimal single-folder Microsoft CAB (MSCF) archive."""
    comp_type = comp_type_override if comp_type_override is not None else (1 if mszip else 0)
    if mszip and comp_type == 1:
        comp_obj = zlib.compressobj(level=6, wbits=-15)
        raw_def = comp_obj.compress(payload) + comp_obj.flush()
        block_data = b"CK" + raw_def
    else:
        block_data = payload

    name_bytes = member_name.encode("ascii") + b"\x00"
    coff_files = 36 + 8  # CFHEADER (36) + 1 CFFOLDER (8)
    cffile_len = 16 + len(name_bytes)
    data_offset = coff_files + cffile_len
    cfdata_hdr = struct.pack("<IHH", 0, len(block_data), len(payload))
    total_size = data_offset + len(cfdata_hdr) + len(block_data)

    cfhdr = struct.pack(
        "<4sIIIIIBBHHHHH",
        b"MSCF",
        0,  # reserved1
        total_size,  # cbCabinet
        0,  # reserved2
        coff_files,  # coffFiles
        0,  # reserved3
        3,  # versionMinor
        1,  # versionMajor
        1,  # cFolders
        1,  # cFiles
        0,  # flags
        0,  # setID
        0,  # iCabinet
    )
    cffolder = struct.pack("<IHH", data_offset, 1, comp_type)
    cffile = struct.pack("<IIHHHH", len(payload), 0, 0, 0, 0, 0x20) + name_bytes
    return cfhdr + cffolder + cffile + cfdata_hdr + block_data


def _build_minimal_onenote(embedded_payload: bytes) -> bytes:
    """Construct a minimal OneNote (.one) stream containing a FileDataStoreObject attachment."""
    one_magic = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"
    fds_guid = b"\xe7\x16\xe3\xbd\x65\x26\x11\x45\xa4\xc4\x8d\x4d\x0b\x7a\x9e\xac"
    header_pad = b"\x00" * 64
    fds_hdr = fds_guid + struct.pack("<Q", len(embedded_payload)) + b"\x00" * 12
    return one_magic + header_pad + fds_hdr + embedded_payload + b"\x00" * 16


def _build_minimal_pyinstaller_pe(member_name: str, payload: bytes) -> bytes:
    """Construct a minimal valid PE executable with a trailing PyInstaller CArchive overlay."""
    pe_stub = bytearray(512)
    pe_stub[0:2] = b"MZ"
    struct.pack_into("<I", pe_stub, 60, 0x80)
    pe_stub[0x80:0x84] = b"PE\x00\x00"

    comp = zlib.compress(payload)
    name_raw = member_name.encode("utf-8") + b"\x00"
    entry_hdr = struct.pack("!IIIIBB", 18 + len(name_raw), 0, len(comp), len(payload), 1, ord("s"))
    toc_bytes = entry_hdr + name_raw

    toc_offset = len(comp)
    toc_len = len(toc_bytes)
    cookie_magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
    pkg_len = len(comp) + len(toc_bytes) + 24
    cookie = cookie_magic + struct.pack("!IIII", pkg_len, toc_offset, toc_len, 311)
    return bytes(pe_stub) + comp + toc_bytes + cookie


def _build_minimal_ole2_with_stream(stream_name: str, payload: bytes) -> bytes:
    """Construct a valid 512-byte sector OLE2 compound file with one regular FAT stream."""
    # Layout:
    # Sector -1 (file offset 0..512): OLE2 Header
    # Sector 0 (offset 512..1024): FAT sector
    # Sector 1 (offset 1024..1536): Directory sector (Root + stream_name)
    # Sector 2..N: stream payload padded to 512-byte sectors
    sector_size = 512
    num_data_sectors = max(1, (len(payload) + sector_size - 1) // sector_size)

    hdr = bytearray(sector_size)
    hdr[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHHH", hdr, 24, 0x003E, 0x0003, 0xFFFE, 9, 6, 0)
    struct.pack_into("<IIIIIIII", hdr, 44, 1, 1, 0, 0x1000, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
    difat = [0] + [0xFFFFFFFF] * 108
    struct.pack_into("<109I", hdr, 76, *difat)

    fat = [0xFFFFFFFF] * (sector_size // 4)
    fat[0] = 0xFFFFFFFD  # FATSECT
    fat[1] = 0xFFFFFFFE  # Directory end
    for idx in range(num_data_sectors):
        sec_idx = 2 + idx
        fat[sec_idx] = (sec_idx + 1) if (idx + 1 < num_data_sectors) else 0xFFFFFFFE
    fat_bytes = struct.pack(f"<{sector_size // 4}I", *fat)

    dir_bytes = bytearray(sector_size)
    # Entry 0: Root Entry
    root_u16 = "Root Entry\x00".encode("utf-16-le")
    dir_bytes[0 : len(root_u16)] = root_u16
    struct.pack_into("<HB", dir_bytes, 64, len(root_u16), 5)  # Root Storage
    struct.pack_into("<II", dir_bytes, 116, 0xFFFFFFFE, 0)
    # Entry 1: Stream
    s_u16 = (stream_name + "\x00").encode("utf-16-le")
    dir_bytes[128 : 128 + len(s_u16)] = s_u16
    struct.pack_into("<HB", dir_bytes, 128 + 64, len(s_u16), 2)  # Stream
    struct.pack_into("<II", dir_bytes, 128 + 116, 2, len(payload))

    padded_payload = payload.ljust(num_data_sectors * sector_size, b"\x00")
    return bytes(hdr) + fat_bytes + bytes(dir_bytes) + padded_payload


def test_heterogeneous_nested_targz_zip_detection_and_unified_budget(tmp_path: Path):
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")

    # Inner zip containing EICAR
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("inner_eicar.txt", EICAR_STRING)

    # Wrap in .tar.gz
    tgz_path = tmp_path / "bundle.tar.gz"
    with tarfile.open(tgz_path, "w:gz") as tf:
        info = tarfile.TarInfo("nested.zip")
        data = zip_buf.getvalue()
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    res = engine.scan_file(tgz_path, use_cache=False)
    assert res.status == FileOutcome.TEST_ARTIFACT
    assert res.verdict == Verdict.TEST_ARTIFACT
    assert any(e.metadata.get("archive_member") == "inner_eicar.txt" for e in res.evidence)

    # Also test XZ nested tar with unified entry limit across outer + inner containers
    txz_path = tmp_path / "budget.tar.xz"
    z2_buf = io.BytesIO()
    with zipfile.ZipFile(z2_buf, "w") as zf:
        for i in range(6):
            zf.writestr(f"f{i}.txt", b"hello")
    with tarfile.open(txz_path, "w:xz") as tf:
        for name, blob in [("one.txt", b"1"), ("two.zip", z2_buf.getvalue())]:
            ti = tarfile.TarInfo(name)
            ti.size = len(blob)
            tf.addfile(ti, io.BytesIO(blob))

    reg = create_default_archive_registry()
    budget = ResourceBudget(max_entries=4, max_depth=3)
    out = reg.scan_archive(txz_path, lambda _p: [], budget=budget)
    assert out is not None
    assert out.limit_exceeded is not None
    assert out.partial_scan is True


def test_tar_symlink_traversal_and_gzip_bomb_guarantees(tmp_path: Path):
    # 1. TAR with symlink + path traversal
    tar_path = tmp_path / "evil.tar"
    with tarfile.open(tar_path, "w") as tf:
        sym = tarfile.TarInfo("sym_escape")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)

        trav = tarfile.TarInfo("../../../escape.txt")
        payload = b"bad"
        trav.size = len(payload)
        tf.addfile(trav, io.BytesIO(payload))

    reg = create_default_archive_registry()
    out = reg.scan_archive(tar_path, lambda _p: [], file_type="tar_archive")
    assert out is not None
    assert out.partial_scan is True
    ids = {e.identifier for e in out.evidence}
    assert {"archive_symlink_entry", "archive_path_traversal"}.issubset(ids)

    # 2. XZ bomb aborted safely on ratio / expanded bytes
    bomb_xz = tmp_path / "bomb.xz"
    bomb_xz.write_bytes(lzma.compress(b"\x00" * (1024 * 1024)))
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    res = engine.scan_file(bomb_xz, use_cache=False)
    assert res.status in (FileOutcome.SUSPICIOUS, FileOutcome.UNSUPPORTED)
    assert res.inspection_complete is False
    assert res.completeness == InspectionCompleteness.PARTIAL
    assert any(e.identifier == "archive_compression_ratio" for e in res.evidence)


def test_apk_ooxml_and_ole2_containers(tmp_path: Path):
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")

    # 1. APK with EICAR in embedded library
    apk_path = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest-stub")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 24)
        zf.writestr("lib/arm64-v8a/libnative.so", EICAR_STRING)
    apk_res = engine.scan_file(apk_path, use_cache=False)
    assert apk_res.status == FileOutcome.TEST_ARTIFACT
    assert apk_res.is_archive is True

    # 2. OLE2 container with embedded EICAR payload stream
    ole_path = tmp_path / "legacy.doc"
    ole_path.write_bytes(_build_minimal_ole2_with_stream("Package", EICAR_STRING))
    ole_res = engine.scan_file(ole_path, use_cache=False)
    assert ole_res.status == FileOutcome.TEST_ARTIFACT
    assert ole_res.is_archive is True


def test_cab_onenote_and_pyinstaller_plugins_and_temp_cleanup(tmp_path: Path):
    before_dirs = set(glob.glob(str(Path(tempfile.gettempdir()) / "sentinel_*")))
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")

    # 1. CAB MSZIP -> TEST_ARTIFACT
    cab_zip = tmp_path / "installer.cab"
    cab_zip.write_bytes(_build_minimal_cab("bin/eicar.com", EICAR_STRING, mszip=True))
    res_cab = engine.scan_file(cab_zip, use_cache=False)
    assert res_cab.status == FileOutcome.TEST_ARTIFACT

    # 2. CAB unsupported compression (LZX comp_type=3) -> UNSUPPORTED, never CLEAN
    cab_lzx = tmp_path / "lzx.cab"
    cab_lzx.write_bytes(_build_minimal_cab("payload.exe", b"LZX_COMPRESSED_DATA", comp_type_override=3))
    res_lzx = engine.scan_file(cab_lzx, use_cache=False)
    assert res_lzx.status == FileOutcome.UNSUPPORTED
    assert res_lzx.verdict == Verdict.UNKNOWN
    assert res_lzx.inspection_complete is False

    reg = create_default_archive_registry()
    lzx_out = reg.scan_archive(cab_lzx, lambda _p: [])
    assert lzx_out is not None
    assert lzx_out.entry_results[0].status == EntryOutcomeStatus.UNSUPPORTED

    # 3. OneNote attachment -> TEST_ARTIFACT
    one_path = tmp_path / "invoice.one"
    one_path.write_bytes(_build_minimal_onenote(EICAR_STRING))
    res_one = engine.scan_file(one_path, use_cache=False)
    assert res_one.status == FileOutcome.TEST_ARTIFACT

    # 4. PyInstaller CArchive overlay -> TEST_ARTIFACT
    pyi_path = tmp_path / "bundled.exe"
    pyi_path.write_bytes(_build_minimal_pyinstaller_pe("bootstrap.py", EICAR_STRING))
    res_pyi = engine.scan_file(pyi_path, use_cache=False)
    assert res_pyi.status == FileOutcome.TEST_ARTIFACT
    assert res_pyi.is_archive is True

    # 5. Normal benign PE without MEI cookie must NOT be flagged is_archive
    benign_pe = bytearray(256)
    benign_pe[0:2] = b"MZ"
    struct.pack_into("<I", benign_pe, 60, 0x80)
    benign_pe[0x80:0x84] = b"PE\x00\x00"
    plain_pe = tmp_path / "plain.exe"
    plain_pe.write_bytes(bytes(benign_pe))
    res_plain = engine.scan_file(plain_pe, use_cache=False)
    assert res_plain.is_archive is False
    assert res_plain.status == FileOutcome.CLEAN

    # 6. Verify no leftover archive temp directories in system temp root
    after_dirs = set(glob.glob(str(Path(tempfile.gettempdir()) / "sentinel_*")))
    assert (after_dirs - before_dirs) == set()
