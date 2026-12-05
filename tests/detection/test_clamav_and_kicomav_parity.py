"""Tests for ClamAV (.hdb/.hsb/.ndb/.ldb/.fp/.cvd) parity & KicomAV container plugins."""

from __future__ import annotations

import gzip
import hashlib
import io
import struct
import tarfile
import zipfile
from pathlib import Path

from sentinel.engine.config import EICAR_STRING
from sentinel.engine.detection.base import FileContext
from sentinel.engine.detection.clamav_engine import ClamAVDetector
from sentinel.engine.intelligence.clamav_importer import (
    ClamAVSignatureImporter,
    ClamAVSignatureSet,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.scanning.archive_scanner import ArchiveScanner


def _make_ar_deb(members: list[tuple[str, bytes]]) -> bytes:
    buf = bytearray(b"!<arch>\n")
    for name, data in members:
        hdr = (
            f"{name[:16]:<16}"
            + f"{0:<12}"
            + f"{0:<6}"
            + f"{0:<6}"
            + f"{'100644':<8}"
            + f"{len(data):<10}"
            + "`\n"
        ).encode("ascii")
        buf.extend(hdr)
        buf.extend(data)
        if len(data) & 1:
            buf.extend(b"\n")
    return bytes(buf)


def _make_minimal_lzh_stored(filename: str, payload: bytes) -> bytes:
    name_bytes = filename.encode("utf-8")
    # Level 0 LZH header: [hdr_sz][cksum][method -lh0-][comp_sz][orig_sz][time 4B][attr][level=0][name_len][name][crc16]
    body_prefix = (
        b"-lh0-"
        + struct.pack("<II", len(payload), len(payload))
        + b"\x00\x00\x00\x00"
        + b"\x20\x00"
        + bytes([len(name_bytes)])
        + name_bytes
        + b"\x00\x00"
    )
    hdr_sz = len(body_prefix)
    cksum = sum(body_prefix) & 0xFF
    return bytes([hdr_sz, cksum]) + body_prefix + payload


def _make_minimal_arj_stored(filename: str, payload: bytes) -> bytes:
    def _block(basic: bytes, data: bytes = b"") -> bytes:
        crc = 0
        return struct.pack("<HH", 0xEA60, len(basic)) + basic + struct.pack("<IH", crc, 0) + data

    # Main header (30 bytes)
    main_basic = bytearray(30)
    main_basic[0] = 30
    # Local member header (30 bytes + filename + NUL)
    member_basic = bytearray(30)
    member_basic[0] = 30
    member_basic[5] = 0  # method 0 stored
    struct.pack_into("<II", member_basic, 12, len(payload), len(payload))
    member_hdr = bytes(member_basic) + filename.encode("ascii") + b"\x00"
    return _block(bytes(main_basic)) + _block(member_hdr, payload) + struct.pack("<HH", 0xEA60, 0)


def test_clamav_importer_formats_cvd_and_detector(tmp_path: Path) -> None:
    payload_hdb = b"CLAMAV_HDB_PAYLOAD_SAMPLE"
    md5_hex = hashlib.md5(payload_hdb, usedforsecurity=False).hexdigest()

    payload_hsb = b"CLAMAV_HSB_SHA256_SAMPLE"
    sha256_hex = hashlib.sha256(payload_hsb).hexdigest()

    payload_fp = b"BENIGN_ALLOWLISTED_FILE"
    fp_sha256 = hashlib.sha256(payload_fp).hexdigest()

    hdb_file = tmp_path / "test.hdb"
    hdb_file.write_text(f"{md5_hex}:{len(payload_hdb)}:Win.Test.Hdb\n", encoding="utf-8")

    hsb_file = tmp_path / "test.hsb"
    hsb_file.write_text(
        f"{sha256_hex}:{len(payload_hsb)}:Win.Test.Hsb\n"
        f"{fp_sha256}:{len(payload_fp)}:FalsePositive.ShouldSkip\n",
        encoding="utf-8",
    )

    ndb_file = tmp_path / "test.ndb"
    ndb_file.write_text(
        f"Win.Test.NdbHex:0:*:{b'EVIL_NDB_MARKER'.hex()}\n",
        encoding="utf-8",
    )

    ldb_file = tmp_path / "test.ldb"
    ldb_file.write_text(
        f"Win.Test.LdbLogical;Engine:81-255,Target:0;(0&1);{b'ALPHA_STAGE'.hex()};{b'BETA_PAYLOAD'.hex()}\n",
        encoding="utf-8",
    )

    fp_file = tmp_path / "allow.fp"
    fp_file.write_text(f"{fp_sha256}:{len(payload_fp)}:Allowlisted\n", encoding="utf-8")

    # Build a synthetic valid ClamAV .cvd archive containing hsb + fp
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        hsb_bytes = hsb_file.read_bytes()
        info = tarfile.TarInfo("daily.hsb")
        info.size = len(hsb_bytes)
        tf.addfile(info, io.BytesIO(hsb_bytes))

        fp_bytes = fp_file.read_bytes()
        fp_info = tarfile.TarInfo("daily.fp")
        fp_info.size = len(fp_bytes)
        tf.addfile(fp_info, io.BytesIO(fp_bytes))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
        gz.write(tar_buf.getvalue())

    cvd_header = b"ClamAV-VDB:05 Dec 2026:27901:2:abcdef:sig:builder:1764900000".ljust(512, b" ")
    cvd_path = tmp_path / "test.cvd"
    cvd_path.write_bytes(cvd_header + gz_buf.getvalue())

    importer = ClamAVSignatureImporter()
    sig_set = ClamAVSignatureSet()
    importer.load_cvd(cvd_path, sig_set)
    importer.load_file(hdb_file, sig_set)
    importer.load_file(ndb_file, sig_set)
    importer.load_file(ldb_file, sig_set)

    assert sig_set.version == "27901"
    assert fp_sha256 in sig_set.false_positives

    # Import into DefinitionStore and ensure FP entry is excluded
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.3.3")
    stats = importer.import_sha256_to_store(sig_set, store)
    assert stats["imported_sha256"] == 1
    assert stats["skipped"] == 1

    detector = ClamAVDetector()
    detector.load_signature_set(sig_set)

    # 1. Exact SHA-256 match
    ctx_hsb = FileContext(
        path=tmp_path / "s1.bin",
        file_type="binary",
        size_bytes=len(payload_hsb),
        sha256=sha256_hex,
        content=payload_hsb,
        content_complete=True,
    )
    assert any(e.identifier == "Win.Test.Hsb" for e in detector.inspect(ctx_hsb))

    # 2. Allowlist (.fp) suppresses hit even if hash was present in .hsb
    ctx_fp = FileContext(
        path=tmp_path / "fp.bin",
        file_type="binary",
        size_bytes=len(payload_fp),
        sha256=fp_sha256,
        content=payload_fp,
        content_complete=True,
    )
    assert detector.inspect(ctx_fp) == []

    # 3. HDB MD5, NDB hex, and LDB logical matches
    ctx_hdb = FileContext(
        path=tmp_path / "hdb.bin",
        file_type="binary",
        size_bytes=len(payload_hdb),
        content=payload_hdb,
        content_complete=True,
    )
    assert any(e.identifier == "Win.Test.Hdb" for e in detector.inspect(ctx_hdb))

    ctx_ndb = FileContext(
        path=tmp_path / "ndb.bin",
        file_type="binary",
        size_bytes=32,
        content=b"head EVIL_NDB_MARKER tail",
        content_complete=True,
    )
    assert any(e.identifier == "Win.Test.NdbHex" for e in detector.inspect(ctx_ndb))

    ctx_ldb = FileContext(
        path=tmp_path / "ldb.bin",
        file_type="binary",
        size_bytes=40,
        content=b"ALPHA_STAGE ... BETA_PAYLOAD",
        content_complete=True,
    )
    assert any(e.identifier == "Win.Test.LdbLogical" for e in detector.inspect(ctx_ldb))

    # 4. Built-in ClamAV rules
    builtin_det = ClamAVDetector()
    ps_payload = b"powershell -nop -w hidden -encodedcommand SQBFAFgA"
    ctx_builtin = FileContext(
        path=tmp_path / "ps.ps1",
        file_type="script",
        size_bytes=len(ps_payload),
        content=ps_payload,
        content_complete=True,
    )
    assert any(e.identifier == "ClamAV.Sentinel.PS_EncodedExec" for e in builtin_det.inspect(ctx_builtin))


def test_kicomav_container_plugins_deb_chm_arj_lzh_alz_and_sfx(tmp_path: Path) -> None:
    scanner = ArchiveScanner()
    inspected_names: list[str] = []

    def _inspect(p: Path):
        inspected_names.append(p.name)
        data = p.read_bytes()
        if EICAR_STRING in data:
            from sentinel.engine.models import DetectionEvidence, EvidenceStrength

            return [
                DetectionEvidence(
                    engine="hash_engine",
                    engine_version="1.3.3",
                    identifier="EICAR_TEST_FILE",
                    category="test_artifact",
                    strength=EvidenceStrength.DEFINITIVE,
                    description="EICAR detected inside container",
                )
            ], []
        return [], []

    # 1. .deb package containing benign metadata + EICAR payload
    deb_path = tmp_path / "sample.deb"
    deb_path.write_bytes(
        _make_ar_deb([("debian-binary", b"2.0\n"), ("eicar.bin", EICAR_STRING)])
    )
    deb_res = scanner.scan_archive(deb_path, "deb_package", _inspect)
    assert deb_res is not None
    assert deb_res.plugin_id == "pkg"
    assert any(e.identifier == "EICAR_TEST_FILE" for e in deb_res.evidence)

    # 2. .chm ITSF file with embedded <script> triggering member inspection
    chm_path = tmp_path / "help.chm"
    chm_path.write_bytes(b"ITSF\x03\x00\x00\x00" + b"<script>alert(1)</script>")
    chm_res = scanner.scan_archive(chm_path, "chm_help", _inspect)
    assert chm_res is not None
    assert chm_res.plugin_id == "chm_msi"
    assert "container_scripts.html" in inspected_names

    # 3. .lzh & .arj stored member extraction
    lzh_path = tmp_path / "legacy.lzh"
    lzh_path.write_bytes(_make_minimal_lzh_stored("drop.com", EICAR_STRING))
    lzh_res = scanner.scan_archive(lzh_path, "lzh_archive", _inspect)
    assert lzh_res is not None and lzh_res.plugin_id == "legacy_arc"
    assert any(e.identifier == "EICAR_TEST_FILE" for e in lzh_res.evidence)

    arj_path = tmp_path / "legacy.arj"
    arj_path.write_bytes(_make_minimal_arj_stored("arj_drop.com", EICAR_STRING))
    arj_res = scanner.scan_archive(arj_path, "arj_archive", _inspect)
    assert arj_res is not None and arj_res.plugin_id == "legacy_arc"
    assert any(e.identifier == "EICAR_TEST_FILE" for e in arj_res.evidence)

    # 4. Unsupported .alz fails closed (partial_scan=True, never silent clean)
    alz_path = tmp_path / "legacy.alz"
    alz_path.write_bytes(b"ALZ\x01\x0a\x00\x00\x00payload")
    alz_res = scanner.scan_archive(alz_path, "alz_archive", _inspect)
    assert alz_res is not None
    assert alz_res.partial_scan is True
    assert alz_res.unsupported_reason

    # 5. PE Self-Extracting (SFX) overlay carving embedded ZIP
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("sfx_inner.txt", "clean inner")
    pe_stub = bytearray(512)
    pe_stub[0:2] = b"MZ"
    struct.pack_into("<I", pe_stub, 60, 0x80)
    pe_stub[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe_stub, 0x80 + 6, 1)  # 1 section
    struct.pack_into("<H", pe_stub, 0x80 + 20, 240)
    sec_off = 0x80 + 24 + 240
    struct.pack_into("<II", pe_stub, sec_off + 16, 0x80, 0x180)
    sfx_path = tmp_path / "sfx_setup.exe"
    sfx_path.write_bytes(bytes(pe_stub) + zip_buf.getvalue())

    assert scanner.is_container(sfx_path, file_type="pe_executable", header=bytes(pe_stub[:64])) is True
    sfx_res = scanner.scan_archive(sfx_path, "sfx_archive", _inspect)
    assert sfx_res is not None
    assert sfx_res.plugin_id == "installer"
