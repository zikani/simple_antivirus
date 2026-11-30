"""Tests for ArchiveScanner safety limits, streaming pipeline, cancellation, and ScanCache."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from sentinel.core.constants import EICAR_STRING
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    CancellationToken,
    FileOutcome,
    ScanProgress,
    ScanRequest,
    Verdict,
)
from sentinel.engine.scanning.archive_scanner import ArchiveScanner
from sentinel.engine.scanning.cache import ScanCache


class _ExplodingDetector(BaseDetector):
    name = "exploding_detector"
    version = "1.0.0"

    def inspect(self, context: FileContext):
        raise RuntimeError("simulated detector crash")


def test_archive_normal_nested_and_eicar_detection(tmp_path: Path):
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as inner_zf:
        inner_zf.writestr("eicar_inside.txt", EICAR_STRING)

    outer_zip = tmp_path / "nested.zip"
    with zipfile.ZipFile(outer_zip, "w") as outer_zf:
        outer_zf.writestr("readme.txt", b"benign note")
        outer_zf.writestr("inner.zip", inner_buf.getvalue())

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    res = engine.scan_file(outer_zip)
    assert res.status == FileOutcome.TEST_ARTIFACT
    assert res.verdict == Verdict.TEST_ARTIFACT


def test_archive_blocks_zip_slip_and_symlinks(tmp_path: Path):
    bad_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../outside_escape.txt", b"escaped payload")
        symlink_info = zipfile.ZipInfo("link.txt")
        symlink_info.external_attr = (0o120777 << 16)
        zf.writestr(symlink_info, b"/etc/passwd")

    scanner = ArchiveScanner()
    outcome = scanner.scan_zip(bad_zip, lambda p: [])
    ids = {ev.identifier for ev in outcome.evidence}
    assert "archive_path_traversal" in ids
    assert "archive_symlink_entry" in ids
    assert not (tmp_path.parent / "outside_escape.txt").exists()


def test_archive_enforces_ratio_entry_and_corrupt_limits(tmp_path: Path):
    # Highly compressible bomb payload
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))

    scanner = ArchiveScanner()
    bomb_out = scanner.scan_zip(bomb_zip, lambda p: [], max_compression_ratio=20.0)
    assert bomb_out.limit_exceeded is not None

    # Too many entries
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for i in range(15):
            zf.writestr(f"f{i}.txt", b"hi")
    many_out = scanner.scan_zip(many_zip, lambda p: [], max_entries=5)
    assert many_out.limit_exceeded is not None

    # Corrupt zip reported as ERROR (never CLEAN)
    corrupt_zip = tmp_path / "corrupt.zip"
    corrupt_zip.write_bytes(b"PK\x03\x04corrupt_not_valid_zip_data")
    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    corrupt_res = engine.scan_file(corrupt_zip)
    assert corrupt_res.status == FileOutcome.ERROR
    assert corrupt_res.verdict == Verdict.UNKNOWN


def test_encrypted_zip_reported_unsupported_never_clean(tmp_path: Path):
    # Craft minimal ZIP local/central record with encrypted bit (flag_bits & 0x1)
    enc_zip = tmp_path / "encrypted.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("secret.txt", b"dummy")
    raw = bytearray(buf.getvalue())
    # Set bit 0 (encrypted) in general purpose bit flag at local header offset 6 & central dir
    raw[6] |= 0x01
    cd_idx = raw.find(b"PK\x01\x02")
    raw[cd_idx + 8] |= 0x01
    enc_zip.write_bytes(bytes(raw))

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    res = engine.scan_file(enc_zip)
    assert res.status == FileOutcome.UNSUPPORTED
    assert res.verdict == Verdict.UNKNOWN


def test_pipeline_cancellation_worker_isolation_and_summary(tmp_path: Path):
    for i in range(25):
        (tmp_path / f"sample_{i}.txt").write_text(f"clean item {i}")

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    engine.register_detector(_ExplodingDetector())

    events: list[ScanProgress] = []
    res = engine.scan(
        ScanRequest(target=tmp_path, max_workers=2, use_cache=False),
        progress_callback=events.append,
    )
    assert res.summary.clean == 0
    assert res.summary.error == 25
    assert res.summary.incomplete == 25
    assert res.summary.detector_error_files == 25
    assert res.summary.inspection_complete is False
    assert res.summary.total_seen == 25
    assert all(
        "exploding_detector" in (item.error_message or "") for item in res.files
    )
    assert any(p.percent == 100 for p in events)

    # Pre-cancelled token exits cleanly without completing full tree
    token = CancellationToken()
    token.cancel()
    cancelled_res = engine.scan(ScanRequest(target=tmp_path, cancellation_token=token))
    assert cancelled_res.cancelled is True
    assert cancelled_res.summary.inspection_complete is False


def test_scan_cache_invalidation_and_error_exclusion(tmp_path: Path):
    target = tmp_path / "mutable.txt"
    target.write_text("clean v1")

    store = DefinitionStore(tmp_path / "defs.db")
    cache = ScanCache(tmp_path / "cache.db")
    engine = SentinelEngine(definition_store=store, cache=cache)

    r1 = engine.scan_file(target, use_cache=True)
    assert r1.cached is False
    assert cache.count() == 1

    r2 = engine.scan_file(target, use_cache=True)
    assert r2.cached is True

    # 1. File content change invalidates cache
    target.write_bytes(EICAR_STRING)
    r3 = engine.scan_file(target, use_cache=True)
    assert r3.cached is False
    assert r3.status == FileOutcome.TEST_ARTIFACT

    # 2. Definition version bump invalidates cache
    store.set_version("9.9.9")
    r4 = engine.scan_file(target, use_cache=True)
    assert r4.cached is False

    # 3. Corrupt/error result must NEVER be cached as clean
    corrupt = tmp_path / "corrupt2.zip"
    corrupt.write_bytes(b"PK\x03\x04invalid")
    r_err = engine.scan_file(corrupt, use_cache=True)
    assert r_err.status == FileOutcome.ERROR
    # Next call should re-evaluate instead of returning cached clean
    r_err2 = engine.scan_file(corrupt, use_cache=True)
    assert r_err2.cached is False
    assert r_err2.status == FileOutcome.ERROR

    # 4. clear() removes all cached rows
    assert cache.clear() >= 1
    assert cache.count() == 0
