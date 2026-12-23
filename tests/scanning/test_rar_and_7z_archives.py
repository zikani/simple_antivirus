"""Tests for bounded 7z and RAR4/RAR5 archive scanning, traversal rejection, and limits."""

from __future__ import annotations

import lzma
import struct
import zlib
from pathlib import Path

from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import FileOutcome
from sentinel.engine.scanning.archive_scanner import ArchiveScanner
from sentinel.engine.scanning.archive.sevenzip_plugin import _decode_7z_stream

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _encode_7z_uint64(val: int) -> bytes:
    if val < 0x80:
        return bytes([val])
    return bytes([0xFF]) + struct.pack("<Q", val)


def _build_minimal_7z(member_name: str, payload: bytes, *, use_lzma2: bool = True) -> bytes:
    """Construct a spec-compliant single-file 7z archive using Copy or LZMA2."""
    if use_lzma2:
        dict_prop = bytes([12])  # 4096-byte dictionary prop encoding
        packed_stream = lzma.compress(
            payload,
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096}],
        )
        codec_id = b"\x21"
        coder_byte = 0x20 | len(codec_id)
        coder_desc = bytes([coder_byte]) + codec_id + _encode_7z_uint64(len(dict_prop)) + dict_prop
    else:
        packed_stream = payload
        codec_id = b"\x00"
        coder_byte = len(codec_id)
        coder_desc = bytes([coder_byte]) + codec_id

    # Build raw kHeader
    pack_info = (
        b"\x06"
        + _encode_7z_uint64(0)  # pack_pos = 0
        + _encode_7z_uint64(1)  # num_pack = 1
        + b"\x09"
        + _encode_7z_uint64(len(packed_stream))
        + b"\x00"
    )
    unpack_info = (
        b"\x07\x0b"
        + _encode_7z_uint64(1)  # num_folders = 1
        + b"\x00"  # external = 0
        + _encode_7z_uint64(1)  # num_coders = 1
        + coder_desc
        + b"\x0c"
        + _encode_7z_uint64(len(payload))
        + b"\x00"
    )
    main_streams = b"\x04" + pack_info + unpack_info + b"\x00"

    utf16_names = member_name.encode("utf-16-le") + b"\x00\x00"
    kname_prop = b"\x00" + utf16_names  # external=0 + UTF-16LE name
    files_info = (
        b"\x05"
        + _encode_7z_uint64(1)
        + b"\x11"
        + _encode_7z_uint64(len(kname_prop))
        + kname_prop
        + b"\x00"
    )
    next_header = b"\x01" + main_streams + files_info + b"\x00"
    next_header_offset = len(packed_stream)
    next_header_crc = zlib.crc32(next_header) & 0xFFFFFFFF

    start_hdr_body = struct.pack("<QQI", next_header_offset, len(next_header), next_header_crc)
    start_hdr_crc = zlib.crc32(start_hdr_body) & 0xFFFFFFFF
    sig_hdr = b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + struct.pack("<I", start_hdr_crc) + start_hdr_body
    return sig_hdr + packed_stream + next_header


def _build_rar4(member_name: str, payload: bytes, *, method: int = 0x30, flags: int = 0x8000) -> bytes:
    """Construct a minimal valid RAR4 archive with one stored (0x30) or compressed entry."""
    magic = b"Rar!\x1a\x07\x00"
    # MAIN_HEAD (13 bytes)
    main_hdr = struct.pack("<HBHHHI", 0, 0x73, 0, 13, 0, 0)[:13]
    name_bytes = member_name.encode("utf-8")
    file_hdr_body = (
        struct.pack(
            "<IIBIIBBHI",
            len(payload),
            len(payload),
            2,
            zlib.crc32(payload) & 0xFFFFFFFF,
            0,
            29,
            method,
            len(name_bytes),
            0x20,
        )
        + name_bytes
    )
    head_size = 7 + len(file_hdr_body)
    file_hdr = struct.pack("<HBHH", 0, 0x74, flags | 0x8000, head_size) + file_hdr_body
    end_hdr = struct.pack("<HBHH", 0, 0x7B, 0x4000, 7)
    return magic + main_hdr + file_hdr + payload + end_hdr


def _encode_vint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_rar5(member_name: str, payload: bytes, *, method: int = 0) -> bytes:
    """Construct a minimal valid RAR5 archive with stored or compressed entry."""
    magic = b"Rar!\x1a\x07\x01\x00"
    # MAIN header (type=1, flags=0)
    main_body = _encode_vint(1) + _encode_vint(0) + _encode_vint(0)
    main_blk = struct.pack("<I", 0) + _encode_vint(len(main_body)) + main_body

    name_bytes = member_name.encode("utf-8")
    # comp_info: method shifted by 7
    comp_info = (method & 0x07) << 7
    file_body = (
        _encode_vint(2)  # HEAD_FILE
        + _encode_vint(0x0002)  # data present flag
        + _encode_vint(len(payload))  # data_size
        + _encode_vint(0)  # file_flags
        + _encode_vint(len(payload))  # unpacked_size
        + _encode_vint(0x20)  # attrs
        + _encode_vint(comp_info)
        + _encode_vint(0)  # host_os
        + _encode_vint(len(name_bytes))
        + name_bytes
    )
    file_blk = struct.pack("<I", 0) + _encode_vint(len(file_body)) + file_body + payload
    end_body = _encode_vint(5) + _encode_vint(0)
    end_blk = struct.pack("<I", 0) + _encode_vint(len(end_body)) + end_body
    return magic + main_blk + file_blk + end_blk


def test_7z_lzma2_archive_detects_eicar_end_to_end(tmp_path: Path):
    arc = tmp_path / "payload.7z"
    arc.write_bytes(_build_minimal_7z("nested/eicar.com", EICAR, use_lzma2=True))

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    res = engine.scan_file(arc, use_cache=False)
    assert res.status == FileOutcome.TEST_ARTIFACT
    assert any(e.metadata.get("archive_member") == "nested/eicar.com" for e in res.evidence)


def test_7z_rejects_path_traversal_and_enforces_size_limit(tmp_path: Path):
    scanner = ArchiveScanner()

    trav = tmp_path / "trav.7z"
    trav.write_bytes(_build_minimal_7z("../../evil.txt", b"safe-payload", use_lzma2=False))
    out = scanner.scan_7z(trav, lambda _p: [])
    assert out.partial_scan is True
    assert any(e.identifier == "archive_path_traversal" for e in out.evidence)
    assert ArchiveScanner.map_non_clean_outcome(out) == FileOutcome.UNSUPPORTED

    big = tmp_path / "big.7z"
    big.write_bytes(_build_minimal_7z("bomb.bin", b"A" * 4096, use_lzma2=True))
    bomb_out = scanner.scan_7z(big, lambda _p: [], max_expanded_bytes=1024, max_compression_ratio=2.0)
    assert bomb_out.limit_exceeded is not None
    assert ArchiveScanner.map_non_clean_outcome(bomb_out) == FileOutcome.UNSUPPORTED


def test_rar4_and_rar5_stored_detection_and_compressed_unsupported(tmp_path: Path):
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")

    rar4_eicar = tmp_path / "stored4.rar"
    rar4_eicar.write_bytes(_build_rar4("doc/eicar.txt", EICAR, method=0x30))
    res4 = engine.scan_file(rar4_eicar, use_cache=False)
    assert res4.status == FileOutcome.TEST_ARTIFACT

    rar5_eicar = tmp_path / "stored5.rar"
    rar5_eicar.write_bytes(_build_rar5("doc/eicar5.txt", EICAR, method=0))
    res5 = engine.scan_file(rar5_eicar, use_cache=False)
    assert res5.status == FileOutcome.TEST_ARTIFACT

    # Proprietary compressed RAR must report UNSUPPORTED truthfully (not silently CLEAN)
    rar5_comp = tmp_path / "compressed5.rar"
    rar5_comp.write_bytes(_build_rar5("doc/secret.exe", b"COMPRESSED_PROPRIETARY_STREAM", method=3))
    res_comp = engine.scan_file(rar5_comp, use_cache=False)
    assert res_comp.status == FileOutcome.UNSUPPORTED
    assert res_comp.inspection_complete is False

    # RAR path traversal rejected safely
    scanner = ArchiveScanner()
    rar_trav = tmp_path / "trav.rar"
    rar_trav.write_bytes(_build_rar4("../escape.exe", b"hello", method=0x30))
    trav_out = scanner.scan_rar(rar_trav, lambda _p: [])
    assert trav_out.partial_scan is True
    assert any(e.identifier == "archive_path_traversal" for e in trav_out.evidence)


def _rewrite_7z_next_header(archive: bytes, next_header: bytes) -> bytes:
    """Replace the unencoded next header and keep the 7z header CRCs valid."""
    packed_size = struct.unpack_from("<Q", archive, 12)[0]
    packed_data = archive[32 : 32 + packed_size]
    next_header_crc = zlib.crc32(next_header) & 0xFFFFFFFF
    start_hdr_body = struct.pack(
        "<QQI", len(packed_data), len(next_header), next_header_crc
    )
    start_hdr_crc = zlib.crc32(start_hdr_body) & 0xFFFFFFFF
    sig_hdr = (
        bytes.fromhex("377abcaf271c0004")
        + struct.pack("<I", start_hdr_crc)
        + start_hdr_body
    )
    return sig_hdr + packed_data + next_header


def test_7z_unknown_header_section_is_unsupported_not_clean(tmp_path: Path):
    """Unknown kHeader sections must not be silently treated as a complete scan."""
    archive = _build_minimal_7z("payload.bin", b"safe-payload", use_lzma2=False)
    next_header_offset = struct.unpack_from("<Q", archive, 12)[0]
    next_header_size = struct.unpack_from("<Q", archive, 20)[0]
    next_header = archive[
        32 + next_header_offset : 32 + next_header_offset + next_header_size
    ]

    # Insert an unknown section before kHeader's end marker.
    assert next_header.endswith(bytes([0]))
    mutated_header = next_header[:-1] + bytes([0x99, 0])
    archive_path = tmp_path / "unknown-section.7z"
    archive_path.write_bytes(_rewrite_7z_next_header(archive, mutated_header))

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    result = engine.scan_file(archive_path, use_cache=False)

    assert result.status == FileOutcome.UNSUPPORTED
    assert result.inspection_complete is False
    assert any(
        "Unsupported 7z header section" in reason
        for reason in result.incomplete_reasons
    )


def test_7z_copy_stream_requires_exact_declared_size():
    """A short stored stream must not be padded/truncated into a clean member."""
    import pytest

    with pytest.raises(ValueError, match="Copy stream length"):
        _decode_7z_stream(b"\x00", b"", b"short", 10, max_output=1024)


def test_7z_lzma2_rejects_truncated_stream():
    """Decoded byte count alone is insufficient: the compression stream must end."""
    import pytest

    payload = b"bounded archive payload" * 8
    packed = lzma.compress(
        payload,
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096}],
    )
    with pytest.raises(ValueError, match="Truncated or size-mismatched"):
        _decode_7z_stream(
            b"\x21", bytes([12]), packed[:-1], len(payload), max_output=4096
        )


def test_7z_lzma1_rejects_truncated_stream():
    """LZMA1 streams must reach their end marker as well as match declared size."""
    import pytest

    payload = b"legacy compression payload" * 8
    encoded = lzma.compress(payload, format=lzma.FORMAT_ALONE)
    props = encoded[:5]
    packed = encoded[13:]
    with pytest.raises((ValueError, lzma.LZMAError)):
        _decode_7z_stream(
            b"\x03\x01\x01",
            props,
            packed[:-1],
            len(payload),
            max_output=4096,
        )


def _wrap_7z_raw_header(packed_stream: bytes, next_header: bytes) -> bytes:
    """Wrap arbitrary packed bytes and an unencoded kHeader into a CRC-valid 7z container."""
    next_header_crc = zlib.crc32(next_header) & 0xFFFFFFFF
    start_hdr_body = struct.pack(
        "<QQI", len(packed_stream), len(next_header), next_header_crc
    )
    start_hdr_crc = zlib.crc32(start_hdr_body) & 0xFFFFFFFF
    sig_hdr = (
        bytes.fromhex("377abcaf271c0004")
        + struct.pack("<I", start_hdr_crc)
        + start_hdr_body
    )
    return sig_hdr + packed_stream + next_header


def _build_7z_files_info(member_name: str, *, external_names: bool = False) -> bytes:
    if external_names:
        kname_prop = b"\x01" + _encode_7z_uint64(0)
    else:
        kname_prop = b"\x00" + member_name.encode("utf-16-le") + b"\x00\x00"
    return (
        b"\x05"
        + _encode_7z_uint64(1)
        + b"\x11"
        + _encode_7z_uint64(len(kname_prop))
        + kname_prop
        + b"\x00"
    )


def test_7z_unsupported_codec_id_is_unsupported_not_clean(tmp_path: Path):
    """Unsupported 7z codec IDs (e.g., BZip2) must fail closed as UNSUPPORTED."""
    packed_stream = b"BZh9dummy"
    codec_id = b"\x04\x02\x02"  # BZip2
    coder_desc = bytes([len(codec_id)]) + codec_id
    pack_info = (
        b"\x06"
        + _encode_7z_uint64(0)
        + _encode_7z_uint64(1)
        + b"\x09"
        + _encode_7z_uint64(len(packed_stream))
        + b"\x00"
    )
    unpack_info = (
        b"\x07\x0b"
        + _encode_7z_uint64(1)
        + b"\x00"
        + _encode_7z_uint64(1)
        + coder_desc
        + b"\x0c"
        + _encode_7z_uint64(16)
        + b"\x00"
    )
    main_streams = b"\x04" + pack_info + unpack_info + b"\x00"
    next_header = b"\x01" + main_streams + _build_7z_files_info("bzip.bin") + b"\x00"
    archive_path = tmp_path / "bzip2.7z"
    archive_path.write_bytes(_wrap_7z_raw_header(packed_stream, next_header))

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    result = engine.scan_file(archive_path, use_cache=False)

    assert result.status == FileOutcome.UNSUPPORTED
    assert result.inspection_complete is False
    assert any("Unsupported 7z codec id" in r for r in result.incomplete_reasons)


def test_7z_external_folder_stream_is_unsupported_not_clean(tmp_path: Path):
    """External kFolder stream references must report UNSUPPORTED."""
    pack_info = (
        b"\x06"
        + _encode_7z_uint64(0)
        + _encode_7z_uint64(1)
        + b"\x09"
        + _encode_7z_uint64(4)
        + b"\x00"
    )
    unpack_info = b"\x07\x0b" + _encode_7z_uint64(1) + b"\x01"
    main_streams = b"\x04" + pack_info + unpack_info + b"\x00"
    next_header = b"\x01" + main_streams + _build_7z_files_info("ext.bin") + b"\x00"
    archive_path = tmp_path / "ext_folder.7z"
    archive_path.write_bytes(_wrap_7z_raw_header(b"1234", next_header))

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    result = engine.scan_file(archive_path, use_cache=False)

    assert result.status == FileOutcome.UNSUPPORTED
    assert result.inspection_complete is False
    assert any("External 7z folder stream" in r for r in result.incomplete_reasons)


def test_7z_multi_coder_pipeline_is_unsupported_not_clean(tmp_path: Path):
    """Stacked multi-coder 7z folders must report UNSUPPORTED instead of partial clean."""
    packed_stream = b"safe-payload"
    copy_coder = bytes([1]) + b"\x00"
    pack_info = (
        b"\x06"
        + _encode_7z_uint64(0)
        + _encode_7z_uint64(1)
        + b"\x09"
        + _encode_7z_uint64(len(packed_stream))
        + b"\x00"
    )
    unpack_info = (
        b"\x07\x0b"
        + _encode_7z_uint64(1)
        + b"\x00"
        + _encode_7z_uint64(2)  # num_coders = 2
        + copy_coder
        + copy_coder
        + b"\x0c"
        + _encode_7z_uint64(len(packed_stream))
        + b"\x00"
    )
    main_streams = b"\x04" + pack_info + unpack_info + b"\x00"
    next_header = b"\x01" + main_streams + _build_7z_files_info("multi.bin") + b"\x00"
    archive_path = tmp_path / "multi_coder.7z"
    archive_path.write_bytes(_wrap_7z_raw_header(packed_stream, next_header))

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    result = engine.scan_file(archive_path, use_cache=False)

    assert result.status == FileOutcome.UNSUPPORTED
    assert result.inspection_complete is False
    assert any("Multi-coder stacked 7z filter" in r for r in result.incomplete_reasons)


def test_7z_external_filenames_are_unsupported_not_clean(tmp_path: Path):
    """External kName streams (prop_id 0x11, external=1) must report UNSUPPORTED."""
    packed_stream = b"safe-payload"
    copy_coder = bytes([1]) + b"\x00"
    pack_info = (
        b"\x06"
        + _encode_7z_uint64(0)
        + _encode_7z_uint64(1)
        + b"\x09"
        + _encode_7z_uint64(len(packed_stream))
        + b"\x00"
    )
    unpack_info = (
        b"\x07\x0b"
        + _encode_7z_uint64(1)
        + b"\x00"
        + _encode_7z_uint64(1)
        + copy_coder
        + b"\x0c"
        + _encode_7z_uint64(len(packed_stream))
        + b"\x00"
    )
    main_streams = b"\x04" + pack_info + unpack_info + b"\x00"
    next_header = (
        b"\x01"
        + main_streams
        + _build_7z_files_info("ignored.bin", external_names=True)
        + b"\x00"
    )
    archive_path = tmp_path / "ext_names.7z"
    archive_path.write_bytes(_wrap_7z_raw_header(packed_stream, next_header))

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    result = engine.scan_file(archive_path, use_cache=False)

    assert result.status == FileOutcome.UNSUPPORTED
    assert result.inspection_complete is False
    assert any("External 7z filenames" in r for r in result.incomplete_reasons)

