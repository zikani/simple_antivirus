"""Regression tests for Patches 05 and 06: shared snapshots, cache HMAC, and archive preflight budgets."""

from __future__ import annotations

from contextlib import closing
import io
import sqlite3
import struct
import zipfile
from pathlib import Path

from sentinel.engine.config import EngineConfig
from sentinel.engine.detection.base import Detector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    InspectionCompleteness,
    ScanRequest,
    Verdict,
)
from sentinel.engine.orchestrator import ScanOrchestrator
from sentinel.engine.scanning.archive_scanner import ArchiveScanner, _preflight_zip_eocd
from sentinel.engine.scanning.cache import ScanCache


class _SnapshotAssertingDetector(Detector):
    name = "snapshot_checker"
    version = "1.0.0"

    def __init__(self, target_to_mutate: Path | None = None, tamper_hash: bool = False) -> None:
        self.target_to_mutate = target_to_mutate
        self.tamper_hash = tamper_hash
        self.saw_shared_content = False

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        self.saw_shared_content = context.content is not None and context.content_complete
        if self.target_to_mutate is not None:
            # Mutate file on disk while detector runs; shared snapshot must isolate bytes
            self.target_to_mutate.write_bytes(b"MUTATED_DURING_SCAN")
        if self.tamper_hash:
            return [
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="bad_evidence",
                    category="test",
                    strength=EvidenceStrength.DEFINITIVE,
                    description="mismatched sha",
                    file_hash="0" * 64,
                )
            ]
        return []


def test_shared_snapshot_and_post_scan_mutation_fail_closed(tmp_path: Path) -> None:
    target = tmp_path / "mutating.bin"
    target.write_bytes(b"ORIGINAL_SNAPSHOT_BYTES")

    store = DefinitionStore(tmp_path / "defs.db")
    cache = ScanCache(tmp_path / "cache.db")
    det = _SnapshotAssertingDetector(target_to_mutate=target)
    orch = ScanOrchestrator(
        config=EngineConfig(),
        definition_store=store,
        detectors=[det],
        cache=cache,
    )

    res = orch.scan(ScanRequest(target=target, use_cache=True))
    assert len(res.files) == 1
    file_res = res.files[0]
    assert det.saw_shared_content is True
    # Because file mutated between snapshot read and post-scan identity check, fail closed & do not cache!
    assert file_res.snapshot_consistent is False
    assert file_res.inspection_complete is False
    assert file_res.completeness == InspectionCompleteness.FAILED


def test_evidence_hash_mismatch_rejected(tmp_path: Path) -> None:
    target = tmp_path / "sample.txt"
    target.write_text("clean text")

    store = DefinitionStore(tmp_path / "defs.db")
    cache = ScanCache(tmp_path / "cache.db")
    orch = ScanOrchestrator(
        config=EngineConfig(),
        definition_store=store,
        detectors=[_SnapshotAssertingDetector(tamper_hash=True)],
        cache=cache,
    )
    res = orch.scan(ScanRequest(target=target, use_cache=False))
    assert len(res.files) == 1
    assert res.files[0].verdict == Verdict.UNKNOWN
    assert res.files[0].inspection_complete is False


def test_scan_cache_rejects_tampered_row_hmac(tmp_path: Path) -> None:
    cache_db = tmp_path / "cache.db"
    cache = ScanCache(cache_db)
    target = tmp_path / "doc.txt"
    target.write_text("clean document")

    st = target.stat()
    store = DefinitionStore(tmp_path / "defs.db")
    orch = ScanOrchestrator(
        config=EngineConfig(),
        definition_store=store,
        detectors=[],
        cache=cache,
    )
    res1 = orch.scan(ScanRequest(target=target, use_cache=True))
    assert res1.files[0].verdict == Verdict.CLEAN

    # Tamper cached verdict directly in SQLite -> row_hmac must detect & reject lookup!
    with closing(sqlite3.connect(cache_db)) as conn:
        conn.execute("UPDATE scan_cache SET verdict = 'malicious', status = 'malicious'")
        conn.commit()

    assert (
        cache.lookup(
            path=target,
            size_bytes=st.st_size,
            mtime_ns=st.st_mtime_ns,
            sha256=res1.files[0].sha256,
            engine_version=EngineConfig().engine_version,
            definition_version=store.version,
            policy_sig=res1.files[0].policy_version,
            device_id=int(st.st_dev),
            inode=int(st.st_ino),
        )
        is None
    )


def test_archive_eocd_preflight_blocks_header_flood_and_propagates_partial(tmp_path: Path) -> None:
    # Build synthetic EOCD claiming 60,000 entries -> rejected BEFORE zipfile parses central dir
    fake_zip = tmp_path / "header_flood.zip"
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,  # EOCD signature
        0,
        0,
        60000,
        60000,
        60000 * 64,
        0,
        0,
    )
    fake_zip.write_bytes(b"\x00" * 64 + eocd)

    preflight_err = _preflight_zip_eocd(fake_zip, max_entries=250, max_headers=1000)
    assert preflight_err is not None
    assert "header pre-allocation limit" in preflight_err

    scanner = ArchiveScanner()
    outcome = scanner.scan_zip(
        fake_zip,
        lambda p: [],
        max_entries=250,
    )
    assert outcome.partial_scan is True
    assert outcome.uninspected_reasons


def test_archive_live_ratio_bomb_propagates_partial_result(tmp_path: Path) -> None:
    bomb = tmp_path / "bomb.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    bomb.write_bytes(buf.getvalue())

    scanner = ArchiveScanner()
    outcome = scanner.scan_zip(
        bomb,
        lambda p: [],
        max_compression_ratio=5.0,
        max_expanded_bytes=2 * 1024 * 1024,
    )
    assert outcome.partial_scan is True
    assert outcome.limit_exceeded is not None
    assert outcome.uninspected_reasons
    assert any(ev.identifier == "archive_compression_ratio" for ev in outcome.evidence)


def test_scan_cache_handles_unsigned_64bit_and_128bit_file_ids(tmp_path: Path) -> None:
    import hashlib
    from sentinel.engine.models import FileOutcome, FileScanResult

    cache = ScanCache(tmp_path / "cache.db")
    target = tmp_path / "win_id.bin"
    target.write_bytes(b"windows-ntfs-file-id-test")
    sha = hashlib.sha256(b"windows-ntfs-file-id-test").hexdigest()

    # Unsigned uint64 (>= 2^63) and 128-bit ReFS (> 2^64) identifiers
    for dev_id, ino_id, mtime_ns in (
        ((1 << 63) + 17, (1 << 64) - 42, (1 << 63) + 999),
        ((1 << 64) + 123456789, (1 << 127) + 987654321, (1 << 64) + 55),
    ):
        result = FileScanResult(
            path=target,
            status=FileOutcome.CLEAN,
            verdict=Verdict.CLEAN,
            file_type="binary",
            size_bytes=25,
            sha256=sha,
            evidence=[],
            reason="clean",
            inspection_complete=True,
            file_identity_verified=True,
            snapshot_consistent=True,
            device_id=dev_id,
            inode=ino_id,
        )
        cache.store(
            result,
            mtime_ns=mtime_ns,
            engine_version="1.0.0",
            definition_version="1.1.0",
            policy_sig="pol-win",
            device_id=dev_id,
            inode=ino_id,
        )
        hit = cache.lookup(
            path=target,
            size_bytes=25,
            mtime_ns=mtime_ns,
            sha256=sha,
            engine_version="1.0.0",
            definition_version="1.1.0",
            policy_sig="pol-win",
            device_id=dev_id,
            inode=ino_id,
        )
        assert hit is not None
        assert hit.cached is True
        assert hit.verdict == Verdict.CLEAN
        assert hit.device_id == dev_id
        assert hit.inode == ino_id
        assert cache.lookup(
            path=target,
            size_bytes=25,
            mtime_ns=mtime_ns,
            sha256=sha,
            engine_version="1.0.0",
            definition_version="1.1.0",
            policy_sig="pol-win",
            device_id=dev_id,
            inode=ino_id + 1,
        ) is None

