"""Deterministic adversarial archive fuzzing and regression corpus (plan.md §20.5).

Verifies that malformed headers, truncation, integer-overflow sizes, compression
bombs, encrypted entries, unsupported codec IDs, nested archives beyond depth
limits, and Zip-Slip/symlink entries:
  1. Never raise uncaught exceptions or hang.
  2. Never produce ``FileOutcome.CLEAN`` when inspection is incomplete/error/unsupported.
  3. Never get cached as clean in ``ScanCache``.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import random
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

from sentinel.engine.api import SentinelEngine
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import FileOutcome, ScanRequest, Verdict
from sentinel.engine.scanning.cache import ScanCache


def _make_engine(tmp_path: Path) -> SentinelEngine:
    return SentinelEngine(
        definition_store=DefinitionStore(tmp_path / "defs.db"),
        cache=ScanCache(tmp_path / "scan_cache.db"),
    )


def _write_and_scan(engine: SentinelEngine, path: Path, data: bytes, **req_kwargs):
    path.write_bytes(data)
    res = engine.scan(ScanRequest(target=path, **req_kwargs)).files[0]
    return res


def test_adversarial_corpus_never_reports_or_caches_clean(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    cases_dir = tmp_path / "corpus"
    cases_dir.mkdir()

    # 1. Truncated / corrupted ZIP with valid local header magic
    bad_zip = b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, 0x7FFFFFFF, 0x7FFFFFFF, 4, 0) + b"a.tx"
    r_zip = _write_and_scan(engine, cases_dir / "truncated_overflow.zip", bad_zip)
    assert r_zip.status != FileOutcome.CLEAN
    assert r_zip.inspection_complete is False

    # 2. Zip-Slip path traversal entry
    slip_buf = io.BytesIO()
    with zipfile.ZipFile(slip_buf, "w") as zf:
        zf.writestr("../../etc/evil.txt", b"safe-bytes")
    r_slip = _write_and_scan(engine, cases_dir / "zip_slip.zip", slip_buf.getvalue())
    assert r_slip.status != FileOutcome.CLEAN
    assert r_slip.inspection_complete is False

    # 3. Compression bomb (high ratio small zip expanding past 1 MB limit)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("bomb.bin", b"A" * (2 * 1024 * 1024))
    r_bomb = _write_and_scan(
        engine,
        cases_dir / "bomb.zip",
        bomb_buf.getvalue(),
        max_archive_expanded_bytes=1024 * 1024,
        max_compression_ratio=20.0,
    )
    assert r_bomb.status != FileOutcome.CLEAN
    assert r_bomb.inspection_complete is False

    # 4. Deeply nested archive exceeding max_archive_depth=1
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("payload.txt", b"hello")
    mid = io.BytesIO()
    with zipfile.ZipFile(mid, "w") as zf:
        zf.writestr("inner.zip", inner.getvalue())
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("mid.zip", mid.getvalue())
    r_nest = _write_and_scan(
        engine,
        cases_dir / "nested.zip",
        outer.getvalue(),
        max_archive_depth=1,
    )
    assert r_nest.status != FileOutcome.CLEAN
    assert r_nest.inspection_complete is False

    # 5. Truncated TAR with declared huge member size
    tar_hdr = bytearray(512)
    tar_hdr[0:8] = b"huge.bin"
    tar_hdr[124:135] = b"77777777777"
    tar_hdr[156:157] = b"0"
    tar_hdr[257:263] = b"ustar\x00"
    tar_hdr[263:265] = b"00"
    tar_hdr[148:156] = b"        "
    chk = sum(tar_hdr)
    tar_hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    r_tar = _write_and_scan(engine, cases_dir / "huge_trunc.tar", bytes(tar_hdr) + b"short")
    assert r_tar.status != FileOutcome.CLEAN
    assert r_tar.inspection_complete is False

    # 6. TAR containing symlink entry
    sym_buf = io.BytesIO()
    with tarfile.open(fileobj=sym_buf, mode="w") as tf:
        info = tarfile.TarInfo("link.txt")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    r_sym = _write_and_scan(engine, cases_dir / "symlink.tar", sym_buf.getvalue())
    assert r_sym.status != FileOutcome.CLEAN
    assert r_sym.inspection_complete is False

    # 7. Truncated GZIP, BZ2, XZ
    gz_data = gzip.compress(b"sentinel-test-content" * 30)
    bz_data = bz2.compress(b"sentinel-test-content" * 30)
    xz_data = lzma.compress(b"sentinel-test-content" * 30)
    for ext, payload in ((".gz", gz_data[:-5]), (".bz2", bz_data[:-5]), (".xz", xz_data[:-6])):
        res = _write_and_scan(engine, cases_dir / f"trunc{ext}", payload)
        assert res.status != FileOutcome.CLEAN
        assert res.inspection_complete is False

    # 8. Truncated 7z, RAR5, ARJ, LZH, CAB, OLE2 magics
    legacy_malformed = {
        "bad.7z": b"7z\xbc\xaf\x27\x1c" + b"\x00" * 26,
        "bad.rar": b"Rar!\x1a\x07\x01\x00" + b"\xff" * 16,
        "bad.arj": b"\x60\xea" + struct.pack("<H", 0xFFFF) + b"\x00" * 12,
        "bad.lzh": bytes([21, 0]) + b"-lh0-" + b"\x00" * 4,
        "bad.cab": b"MSCF" + b"\x00" * 20 + struct.pack("<H", 5),
        "bad.doc": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32,
    }
    for name, raw in legacy_malformed.items():
        res = _write_and_scan(engine, cases_dir / name, raw)
        assert res.status != FileOutcome.CLEAN, f"{name} falsely reported CLEAN"
        assert res.inspection_complete is False, f"{name} falsely marked complete"

    # 9. Encrypted RAR5 header flag (missing password)
    rar5_sig = b"Rar!\x1a\x07\x01\x00"
    enc_hdr_body = bytes([0x04, 0x00, 0x00])  # Encryption header type 4
    enc_crc = zlib.crc32(bytes([len(enc_hdr_body)]) + enc_hdr_body) & 0xFFFFFFFF
    rar5_enc = rar5_sig + struct.pack("<I", enc_crc) + bytes([len(enc_hdr_body)]) + enc_hdr_body
    r_rar_enc = _write_and_scan(engine, cases_dir / "enc.rar", rar5_enc)
    assert r_rar_enc.status != FileOutcome.CLEAN
    assert r_rar_enc.inspection_complete is False

    # Re-scanning with cache enabled must still never return a cached CLEAN verdict
    for sample in cases_dir.iterdir():
        depth = 1 if sample.name == "nested.zip" else 3
        res_again = engine.scan(ScanRequest(target=sample, use_cache=True, max_archive_depth=depth)).files[0]
        assert res_again.status != FileOutcome.CLEAN, f"Cached CLEAN on {sample.name}"
        assert res_again.verdict != Verdict.MALICIOUS or res_again.status == FileOutcome.MALICIOUS


def test_deterministic_archive_header_mutation_fuzz(tmp_path: Path) -> None:
    """Mutate valid container headers deterministically across 60 seeded iterations."""
    rng = random.Random(20261223)
    engine = _make_engine(tmp_path)
    fuzz_dir = tmp_path / "fuzz"
    fuzz_dir.mkdir()

    # Build valid minimal seeds
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hello.txt", b"benign text payload" * 10)
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        data = b"benign tar payload" * 10
        info = tarfile.TarInfo("hello.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    seeds = [
        (".zip", zip_buf.getvalue(), 4),
        (".tar", tar_buf.getvalue(), 0),
        (".gz", gzip.compress(b"hello" * 40), 2),
        (".bz2", bz2.compress(b"hello" * 40), 3),
        (".xz", lzma.compress(b"hello" * 40), 6),
    ]

    for idx in range(60):
        ext, base, magic_len = seeds[idx % len(seeds)]
        mutated = bytearray(base)
        op = idx % 3
        if op == 0 and len(mutated) > magic_len + 4:
            # Flip 1-3 random bytes after magic prefix
            for _ in range(rng.randint(1, 3)):
                pos = rng.randint(magic_len, len(mutated) - 1)
                mutated[pos] ^= rng.randint(1, 255)
        elif op == 1 and len(mutated) > magic_len + 2:
            # Truncate tail
            cut = rng.randint(magic_len + 1, len(mutated) - 1)
            mutated = mutated[:cut]
        else:
            # Inject 0xFF overflow bytes mid-header
            pos = min(len(mutated) - 1, magic_len + rng.randint(0, 8))
            mutated[pos : pos + 4] = b"\xff\xff\xff\xff"

        target = fuzz_dir / f"mut_{idx:03d}{ext}"
        target.write_bytes(bytes(mutated))
        res = engine.scan(
            ScanRequest(
                target=target,
                archive_timeout_seconds=1.0,
                max_archive_expanded_bytes=2 * 1024 * 1024,
            )
        ).files[0]
        # Never crash; if marked incomplete, status MUST NOT be CLEAN.
        if not res.inspection_complete:
            assert res.status != FileOutcome.CLEAN, f"Incomplete fuzz case {target.name} marked CLEAN"
