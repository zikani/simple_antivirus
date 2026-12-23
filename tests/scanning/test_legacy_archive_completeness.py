"""Regression tests for incomplete legacy archive termination."""

from __future__ import annotations

import io
import struct
import tarfile
import zlib
from pathlib import Path

from sentinel.engine.scanning.archive_scanner import ArchiveScanner


def _scan_arj(path: Path):
    header = path.read_bytes()[:32]
    return ArchiveScanner().scan_archive(
        path,
        "arj_archive",
        lambda _member: [],
        header=header,
    )


def test_arj_truncated_signature_is_not_reported_as_complete(tmp_path: Path) -> None:
    archive = tmp_path / "truncated-signature.arj"
    archive.write_bytes(b"\x60\xea\x01")

    outcome = _scan_arj(archive)

    assert outcome is not None
    assert outcome.partial_scan is True
    assert outcome.corrupt_error is not None
    assert "Truncated ARJ block signature" in outcome.corrupt_error


def test_arj_missing_end_marker_is_not_reported_as_complete(tmp_path: Path) -> None:
    archive = tmp_path / "missing-end-marker.arj"
    # One minimal main header with no following ARJ end marker.
    archive.write_bytes(b"\x60\xea\x01\x00\x00" + bytes(6))

    outcome = _scan_arj(archive)

    assert outcome is not None
    assert outcome.partial_scan is True
    assert outcome.corrupt_error == "ARJ archive is missing its end marker."



def test_lzh_truncated_header_is_not_reported_as_complete(tmp_path: Path) -> None:
    archive = tmp_path / "truncated-header.lzh"
    # LZH layout: hdr_sz (1B) + hdr_cksum (1B) + method (5B) + truncated remainder.
    archive.write_bytes(bytes([21, 0]) + b"-lh0-" + bytes(4))

    header = archive.read_bytes()
    outcome = ArchiveScanner().scan_archive(
        archive,
        "lzh_archive",
        lambda _member: [],
        header=header,
    )

    assert outcome is not None
    assert outcome.partial_scan is True
    assert outcome.corrupt_error == "Truncated LZH header; archive end is unverified."
    assert outcome.uninspected_reasons


def test_lzh_valid_stored_archive_terminates_cleanly_on_nul_byte(tmp_path: Path) -> None:
    """Regression for b'\\x00' vs b'\\\\x00' end-marker bug in _scan_lzh."""
    payload = b"hello-lzh"
    name = b"hi.txt"
    prefix = (
        bytes([0, 0])
        + b"-lh0-"
        + struct.pack("<II", len(payload), len(payload))
        + bytes(4)  # mtime
        + bytes([0x20, 0])  # attr, level=0
    )
    rest = bytes([len(name)]) + name + bytes(2)  # name + crc16
    hdr_sz = len(prefix) + len(rest) - 2
    hdr = bytes([hdr_sz]) + prefix[1:] + rest
    archive = tmp_path / "valid.lzh"
    archive.write_bytes(hdr + payload + b"\x00")

    scanned: list[str] = []
    outcome = ArchiveScanner().scan_archive(
        archive,
        "lzh_archive",
        lambda member: scanned.append(member.name) or [],
        header=archive.read_bytes()[:32],
    )

    assert outcome is not None
    assert outcome.partial_scan is False
    assert outcome.corrupt_error is None
    assert outcome.entries_scanned == 1
    assert len(scanned) == 1


def test_lzh_invalid_header_size_is_flagged_incomplete(tmp_path: Path) -> None:
    archive = tmp_path / "bad-hdr-sz.lzh"
    archive.write_bytes(bytes([5, 0]) + b"-lh0-" + bytes(16))

    outcome = ArchiveScanner().scan_archive(
        archive,
        "lzh_archive",
        lambda _member: [],
        header=archive.read_bytes()[:32],
    )

    assert outcome is not None
    assert outcome.partial_scan is True
    assert outcome.corrupt_error == "Invalid LZH header size."
    assert outcome.uninspected_reasons


def test_arj_extended_header_past_eof_and_invalid_first_hdr_sz(tmp_path: Path) -> None:
    # Extended header claims 64 bytes past EOF
    ext_eof = tmp_path / "ext-eof.arj"
    basic = bytes(30)
    ext_eof.write_bytes(b"\x60\xea" + struct.pack("<H", len(basic)) + basic + struct.pack("<IH", 0, 64))
    out_ext = _scan_arj(ext_eof)
    assert out_ext is not None
    assert out_ext.partial_scan is True
    assert out_ext.corrupt_error == "ARJ extended header extends beyond EOF."
    assert out_ext.uninspected_reasons

    # Second block with invalid first_hdr_sz (< 30)
    bad_first = tmp_path / "bad-first-hdr.arj"
    main_blk = b"\x60\xea" + struct.pack("<H", 30) + bytes([30]) + bytes(29) + struct.pack("<IH", 0, 0)
    file_basic = bytes([10]) + bytes(29)
    file_blk = b"\x60\xea" + struct.pack("<H", len(file_basic)) + file_basic + struct.pack("<IH", 0, 0)
    bad_first.write_bytes(main_blk + file_blk + b"\x60\xea\x00\x00")
    out_bad = _scan_arj(bad_first)
    assert out_bad is not None
    assert out_bad.partial_scan is True
    assert out_bad.corrupt_error == "Invalid ARJ local header size."
    assert out_bad.uninspected_reasons


def _encode_vint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def test_rar4_and_rar5_end_marker_unknown_block_and_encryption_record(tmp_path: Path) -> None:
    scanner = ArchiveScanner()

    # RAR4 missing end marker
    rar4_no_end = tmp_path / "no-end4.rar"
    rar4_main = struct.pack("<HBHHHI", 0, 0x73, 0, 13, 0, 0)[:13]
    rar4_no_end.write_bytes(b"Rar!\x1a\x07\x00" + rar4_main)
    out4 = scanner.scan_rar(rar4_no_end, lambda _m: [])
    assert out4.partial_scan is True
    assert "missing its end marker" in (out4.corrupt_error or "")
    assert out4.uninspected_reasons

    # RAR4 unknown block type
    rar4_unk = tmp_path / "unk4.rar"
    unk_blk = struct.pack("<HBHH", 0, 0x7F, 0, 7)
    rar4_unk.write_bytes(b"Rar!\x1a\x07\x00" + rar4_main + unk_blk)
    out4_unk = scanner.scan_rar(rar4_unk, lambda _m: [])
    assert out4_unk.partial_scan is True
    assert "Unsupported RAR4 block type" in (out4_unk.unsupported_reason or "")
    assert out4_unk.uninspected_reasons

    # RAR5 missing end marker
    rar5_main_body = _encode_vint(1) + _encode_vint(0) + _encode_vint(0)
    rar5_main_blk = struct.pack("<I", 0) + _encode_vint(len(rar5_main_body)) + rar5_main_body
    rar5_no_end = tmp_path / "no-end5.rar"
    rar5_no_end.write_bytes(b"Rar!\x1a\x07\x01\x00" + rar5_main_blk)
    out5 = scanner.scan_rar(rar5_no_end, lambda _m: [])
    assert out5.partial_scan is True
    assert "missing its end marker" in (out5.corrupt_error or "")
    assert out5.uninspected_reasons

    # RAR5 unknown header type (e.g., 9)
    rar5_unk_body = _encode_vint(9) + _encode_vint(0)
    rar5_unk_blk = struct.pack("<I", 0) + _encode_vint(len(rar5_unk_body)) + rar5_unk_body
    rar5_unk = tmp_path / "unk5.rar"
    rar5_unk.write_bytes(b"Rar!\x1a\x07\x01\x00" + rar5_main_blk + rar5_unk_blk)
    out5_unk = scanner.scan_rar(rar5_unk, lambda _m: [])
    assert out5_unk.partial_scan is True
    assert "Unsupported RAR5 header type" in (out5_unk.unsupported_reason or "")
    assert out5_unk.uninspected_reasons

    # RAR5 encrypted file extra record (type 0x01)
    enc_rec_inner = _encode_vint(0x01) + b"\x00"
    extra_area = _encode_vint(len(enc_rec_inner)) + enc_rec_inner
    name = b"secret.bin"
    payload = b"ciphertext"
    file_body = (
        _encode_vint(2)
        + _encode_vint(0x0003)  # extra + data present
        + _encode_vint(len(extra_area))
        + _encode_vint(len(payload))
        + _encode_vint(0)
        + _encode_vint(len(payload))
        + _encode_vint(0x20)
        + _encode_vint(0)
        + _encode_vint(0)
        + _encode_vint(len(name))
        + name
        + extra_area
    )
    file_blk = struct.pack("<I", 0) + _encode_vint(len(file_body)) + file_body + payload
    end_body = _encode_vint(5) + _encode_vint(0)
    end_blk = struct.pack("<I", 0) + _encode_vint(len(end_body)) + end_body
    rar5_enc = tmp_path / "enc5.rar"
    rar5_enc.write_bytes(b"Rar!\x1a\x07\x01\x00" + rar5_main_blk + file_blk + end_blk)
    out5_enc = scanner.scan_rar(rar5_enc, lambda _m: [])
    assert out5_enc.partial_scan is True
    assert out5_enc.encrypted_entries == 1
    assert any("encrypted_rar5_entry" in r for r in out5_enc.uninspected_reasons)


def _build_cab(
    *,
    flags: int = 0,
    comp_type: int = 0,
    i_folder: int = 0,
    cb_file: int | None = None,
    block_raw: bytes = b"hello",
    cb_uncomp: int = 5,
    extra_after_hdr: bytes = b"",
    member_name: bytes = b"a.txt",
) -> bytes:
    if cb_file is None:
        cb_file = cb_uncomp
    cffile = struct.pack("<IIHHHH", cb_file, 0, i_folder, 0, 0, 0x20) + member_name + b"\x00"
    coff_files = 36 + len(extra_after_hdr) + 8
    coff_data = coff_files + len(cffile)
    cffolder = struct.pack("<IHH", coff_data, 1, comp_type)
    cfdata = struct.pack("<IHH", 0, len(block_raw), cb_uncomp) + block_raw
    total_sz = coff_data + len(cfdata)
    cfhdr = b"MSCF\x00\x00\x00\x00" + struct.pack(
        "<IIIIBBHHHHH", total_sz, 0, coff_files, 0, 3, 1, 1, 1, flags, 0, 0
    )
    return cfhdr + extra_after_hdr + cffolder + cffile + cfdata


def test_cab_multivolume_orphan_folder_and_truncation_cases(tmp_path: Path) -> None:
    scanner = ArchiveScanner()

    # Multi-volume PREV_CABINET flag
    mv_prev = tmp_path / "mv-prev.cab"
    mv_prev.write_bytes(_build_cab(flags=0x0001, extra_after_hdr=b"prev.cab\x00disk0\x00"))
    out_mv = scanner.scan_archive(mv_prev, "cab_archive", lambda _m: [], header=mv_prev.read_bytes()[:32])
    assert out_mv is not None and out_mv.partial_scan is True
    assert "multivolume_cab_prev" in out_mv.uninspected_reasons

    # Orphaned / spanned folder index (e.g., 0xFFFD)
    orphan = tmp_path / "orphan.cab"
    orphan.write_bytes(_build_cab(i_folder=0xFFFD))
    out_orphan = scanner.scan_archive(orphan, "cab_archive", lambda _m: [], header=orphan.read_bytes()[:32])
    assert out_orphan is not None and out_orphan.partial_scan is True
    assert any("cab_folder_unavailable" in r for r in out_orphan.uninspected_reasons)

    # Truncated stored CFDATA block (cb_data < cb_uncomp)
    short_stored = tmp_path / "short-stored.cab"
    short_stored.write_bytes(_build_cab(comp_type=0, block_raw=b"hi", cb_uncomp=10))
    out_stored = scanner.scan_archive(short_stored, "cab_archive", lambda _m: [], header=short_stored.read_bytes()[:32])
    assert out_stored is not None and out_stored.partial_scan is True
    assert "Truncated CAB stored CFDATA block" in (out_stored.corrupt_error or "")

    # Truncated MSZIP block (size mismatch vs cb_uncomp)
    comp = zlib.compressobj(wbits=-15)
    mszip_raw = b"CK" + comp.compress(b"abc") + comp.flush()
    short_mszip = tmp_path / "short-mszip.cab"
    short_mszip.write_bytes(_build_cab(comp_type=1, block_raw=mszip_raw, cb_uncomp=10))
    out_mszip = scanner.scan_archive(short_mszip, "cab_archive", lambda _m: [], header=short_mszip.read_bytes()[:32])
    assert out_mszip is not None and out_mszip.partial_scan is True
    assert "MSZIP" in (out_mszip.corrupt_error or "")

    # Member extends past folder stream
    past_stream = tmp_path / "past-stream.cab"
    past_stream.write_bytes(_build_cab(comp_type=0, block_raw=b"12345", cb_uncomp=5, cb_file=20))
    out_past = scanner.scan_archive(past_stream, "cab_archive", lambda _m: [], header=past_stream.read_bytes()[:32])
    assert out_past is not None and out_past.partial_scan is True
    assert "extends past folder stream" in (out_past.corrupt_error or "")


def test_tar_truncated_member_and_deb_trailing_bytes(tmp_path: Path) -> None:
    scanner = ArchiveScanner()

    # Build a TAR claiming 500 bytes for member, truncate file after 100 bytes of content
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("payload.bin")
        info.size = 500
        tf.addfile(info, io.BytesIO(b"A" * 500))
    tar_path = tmp_path / "truncated.tar"
    tar_path.write_bytes(buf.getvalue()[: 512 + 100])
    out_tar = scanner.scan_archive(tar_path, "tar_archive", lambda _m: [], header=tar_path.read_bytes()[:512])
    assert out_tar is not None and out_tar.partial_scan is True
    assert out_tar.corrupt_error is not None
    assert out_tar.uninspected_reasons

    # DEB ar archive with trailing truncated header bytes
    member_data = b"2.0\n"
    ar_hdr = (
        b"debian-binary/  "
        + b"0           "
        + b"0     "
        + b"0     "
        + b"100644  "
        + f"{len(member_data):<10}".encode("ascii")
        + b"`\n"
    )
    deb_path = tmp_path / "trailing.deb"
    deb_path.write_bytes(b"!<arch>\n" + ar_hdr + member_data + b"trunc-hdr")
    out_deb = scanner.scan_archive(deb_path, "deb_package", lambda _m: [], header=deb_path.read_bytes()[:16])
    assert out_deb is not None and out_deb.partial_scan is True
    assert "Truncated trailing ar header bytes" in (out_deb.corrupt_error or "")
    assert out_deb.uninspected_reasons


def test_pyinstaller_missing_cookie_trailing_toc_and_truncated_zlib(tmp_path: Path) -> None:
    scanner = ArchiveScanner()

    # Missing cookie when forced as pyinstaller_bundle
    no_cookie = tmp_path / "no-cookie.exe"
    no_cookie.write_bytes(b"MZ" + b"\x00" * 64)
    out_nc = scanner.scan_archive(no_cookie, "pyinstaller_bundle", lambda _m: [], header=no_cookie.read_bytes()[:16])
    assert out_nc is not None and out_nc.partial_scan is True
    assert "cookie missing" in (out_nc.corrupt_error or "")

    # Trailing truncated TOC bytes
    mei_cookie = b"MEI\x0c\x0b\x0a\x0b\x0e" + struct.pack("!IIII", 34, 0, 10, 311)
    bad_toc = tmp_path / "bad-toc.exe"
    bad_toc.write_bytes(b"MZ" + b"\x00" * 64 + b"X" * 10 + mei_cookie)
    out_toc = scanner.scan_archive(bad_toc, "pyinstaller_bundle", lambda _m: [], header=bad_toc.read_bytes()[:16])
    assert out_toc is not None and out_toc.partial_scan is True
    assert "Truncated trailing PyInstaller TOC" in (out_toc.corrupt_error or "")

    # Truncated zlib stream in TOCEntry
    full_z = zlib.compress(b"print('hello world')" * 5)
    trunc_z = full_z[:-4]
    name = b"main.py\x00"
    entry_sz = 18 + len(name)
    toc_entry = struct.pack("!IIIIBB", entry_sz, 0, len(trunc_z), 100, 1, ord("s")) + name
    pkg_len = len(trunc_z) + len(toc_entry) + 24
    cookie = b"MEI\x0c\x0b\x0a\x0b\x0e" + struct.pack("!IIII", pkg_len, len(trunc_z), len(toc_entry), 311)
    bad_z = tmp_path / "bad-zlib.exe"
    bad_z.write_bytes(b"MZ" + b"\x00" * 64 + trunc_z + toc_entry + cookie)
    out_z = scanner.scan_archive(bad_z, "pyinstaller_bundle", lambda _m: [], header=bad_z.read_bytes()[:16])
    assert out_z is not None and out_z.partial_scan is True
    assert out_z.corrupt_error is not None
    assert out_z.uninspected_reasons


def _build_minimal_ole2(*, stream_start: int, stream_size: int) -> bytes:
    """Build a minimal 512-byte-sector OLE2 file with 1 FAT sector and 1 Dir sector."""
    sector_size = 512
    hdr = bytearray(sector_size)
    hdr[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", hdr, 30, 9)  # sector_shift = 9 (512B)
    struct.pack_into("<I", hdr, 44, 1)  # num_fat_sectors = 1
    struct.pack_into("<I", hdr, 48, 1)  # first_dir_sect = 1
    struct.pack_into("<I", hdr, 56, 4096)  # mini_cutoff
    struct.pack_into("<I", hdr, 60, 0xFFFFFFFE)  # first_minifat = END
    for i in range(109):
        struct.pack_into("<I", hdr, 76 + i * 4, 0xFFFFFFFF)
    struct.pack_into("<I", hdr, 76, 0)  # FAT is sector 0

    fat = [0xFFFFFFFF] * (sector_size // 4)
    fat[0] = 0xFFFFFFFD  # FATSECT
    fat[1] = 0xFFFFFFFE  # Directory end
    fat[2] = 0xFFFFFFFE  # Payload sector end
    fat_sec = struct.pack(f"<{len(fat)}I", *fat)

    dir_sec = bytearray(sector_size)
    # Entry 0: Root Entry (type 5)
    root_name = "Root Entry\x00".encode("utf-16-le")
    dir_sec[: len(root_name)] = root_name
    struct.pack_into("<H", dir_sec, 64, len(root_name))
    dir_sec[66] = 5
    struct.pack_into("<I", dir_sec, 116, 0xFFFFFFFE)
    # Entry 1: Stream (type 2)
    s_name = "Payload\x00".encode("utf-16-le")
    dir_sec[128 : 128 + len(s_name)] = s_name
    struct.pack_into("<H", dir_sec, 128 + 64, len(s_name))
    dir_sec[128 + 66] = 2
    struct.pack_into("<I", dir_sec, 128 + 116, stream_start)
    struct.pack_into("<Q", dir_sec, 128 + 120, stream_size)

    data_sec = b"X" * sector_size
    return bytes(hdr) + fat_sec + bytes(dir_sec) + data_sec


def test_ole2_missing_chain_and_truncated_stream(tmp_path: Path) -> None:
    scanner = ArchiveScanner()

    no_chain = tmp_path / "no-chain.doc"
    no_chain.write_bytes(_build_minimal_ole2(stream_start=0xFFFFFFFE, stream_size=64))
    out_nc = scanner.scan_archive(no_chain, "ole_compound", lambda _m: [], header=no_chain.read_bytes()[:16])
    assert out_nc is not None and out_nc.partial_scan is True
    assert "no sector chain" in (out_nc.corrupt_error or "")
    assert out_nc.uninspected_reasons

    trunc = tmp_path / "trunc-stream.doc"
    trunc.write_bytes(_build_minimal_ole2(stream_start=2, stream_size=8192))
    out_tr = scanner.scan_archive(trunc, "ole_compound", lambda _m: [], header=trunc.read_bytes()[:16])
    assert out_tr is not None and out_tr.partial_scan is True
    assert "truncated" in (out_tr.corrupt_error or "")
    assert out_tr.uninspected_reasons


def test_chm_msi_fragment_cap_and_installer_size_cap(tmp_path: Path) -> None:
    from sentinel.engine.scanning.archive.base import ArchiveScanContext, ResourceBudget
    from sentinel.engine.scanning.archive.chm_msi_plugin import ChmMsiContainerPlugin
    from sentinel.engine.scanning.archive.installer_plugin import InstallerContainerPlugin

    # CHM with >16 script fragments
    scripts = b"".join(f"<script>var x={i};</script>".encode() for i in range(20))
    chm = tmp_path / "many.chm"
    chm.write_bytes(b"ITSF" + b"\x00" * 16 + scripts)
    ctx_chm = ArchiveScanContext(
        inspect_file_fn=lambda _p: [],
        scan_nested_fn=lambda _p, _b: None,
        budget=ResourceBudget(max_expanded_bytes=1024 * 1024),
    )
    out_chm = ChmMsiContainerPlugin().scan(chm, ctx_chm)
    assert out_chm.partial_scan is True
    assert out_chm.skipped_entries == 4
    assert any("chm_msi_script_fragment_limit" in r for r in out_chm.uninspected_reasons)

    # Installer exceeding carve budget
    inst = tmp_path / "big_setup.exe"
    inst.write_bytes(b"MZ" + b"\x00" * 1024 + b"Inno Setup Setup Data" + b"\x00" * 512)
    ctx_inst = ArchiveScanContext(
        inspect_file_fn=lambda _p: [],
        scan_nested_fn=lambda _p, _b: None,
        budget=ResourceBudget(max_expanded_bytes=256),
    )
    out_inst = InstallerContainerPlugin().scan(inst, ctx_inst)
    assert out_inst.partial_scan is True
    assert out_inst.limit_exceeded is not None
    assert any(e.identifier == "archive_size_limit" for e in out_inst.evidence)

