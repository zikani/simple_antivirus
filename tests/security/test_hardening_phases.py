"""Security & resilience tests covering Phases 1–3 hardening requirements."""

from __future__ import annotations

from contextlib import closing
import hashlib
import io
import os
import struct
import sys
import time
import zipfile
from pathlib import Path

import pytest

from sentinel.core.quarantine import QuarantineManager
from sentinel.core.realtime import ProtectionHealth, RealTimeProtection
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.base import Detector, FileContext
from sentinel.engine.detection.static_analyzer import parse_pe_bytes
from sentinel.engine.errors import QuarantineError, UpdateError
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater
from sentinel.engine.models import (
    DetectionEvidence,
    FileOutcome,
    InspectionCompleteness,
    Verdict,
)
from sentinel.engine.response.quarantine import (
    RecoverableQuarantineService,
    build_windows_vault_sddl,
)
from sentinel.engine.scanning.archive_scanner import ArchiveScanner
from sentinel.engine.scanning.cache import ScanCache
from sentinel.engine.scanning.traversal import iter_scan_targets


def test_windows_vault_sddl_builder_grants_strict_principals_only():
    dir_sddl = build_windows_vault_sddl("S-1-5-21-100-200-300-1001", is_dir=True)
    file_sddl = build_windows_vault_sddl("S-1-5-21-100-200-300-1001", is_dir=False)

    assert dir_sddl.startswith("D:P")
    assert "(A;OICI;FA;;;SY)" in dir_sddl
    assert "(A;OICI;FA;;;BA)" in dir_sddl
    assert "(A;OICI;FA;;;S-1-5-21-100-200-300-1001)" in dir_sddl
    assert "WD" not in dir_sddl  # Never Everyone
    assert "AU" not in dir_sddl  # Never Authenticated Users
    assert "(A;;FA;;;S-1-5-21-100-200-300-1001)" in file_sddl


def test_quarantine_identity_swap_aborts_source_deletion(tmp_path: Path, monkeypatch):
    vault = tmp_path / "vault"
    service = RecoverableQuarantineService(vault, encrypt=True)

    target = tmp_path / "swap.exe"
    target.write_bytes(b"ORIGINAL-CONTENT-111")

    orig_unlink = service._verify_and_unlink_source

    def _swap_before_unlink(orig: Path, captured_stat: os.stat_result):
        # Simulate external process replacing source file right before unlink
        orig.write_bytes(b"REPLACEMENT-USER-DATA-2222222222")
        return orig_unlink(orig, captured_stat)

    monkeypatch.setattr(service, "_verify_and_unlink_source", _swap_before_unlink)

    with pytest.raises(QuarantineError):
        service.isolate(target, verdict="malicious", reason="Swap test", remove_source=True)

    # Replacement file MUST NOT be deleted and no verified entry committed
    assert target.read_bytes() == b"REPLACEMENT-USER-DATA-2222222222"


def test_legacy_quarantine_restore_rejects_vault_escape_and_symlinks(tmp_path: Path):
    from sentinel.core.database import Database

    db = Database()
    mgr = QuarantineManager(db)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside")
    rec_escape_id = db.add_quarantine_record(
        original_path=str(tmp_path / "dest.txt"),
        quarantine_path=str(outside),
        filename="outside.txt",
        threat_type="KnownThreat",
        reason="Escape attempt",
    )
    assert mgr.restore(rec_escape_id) is False
    assert mgr.delete_permanently(rec_escape_id) is False
    assert outside.exists()

    if sys.platform != "win32":
        inside_link = Path(mgr._service.vault_dir) / "escape_link.bin"
        inside_link.parent.mkdir(parents=True, exist_ok=True)
        try:
            inside_link.symlink_to(outside)
            rec_link_id = db.add_quarantine_record(
                original_path=str(tmp_path / "dest2.txt"),
                quarantine_path=str(inside_link),
                filename="escape_link.bin",
                threat_type="KnownThreat",
                reason="Symlink attempt",
            )
            assert mgr.restore(rec_link_id) is False
        finally:
            if inside_link.is_symlink():
                inside_link.unlink()


def test_updater_blocks_dns_ssrf_non_443_ports_and_redirect_rebinding(tmp_path: Path):
    store = DefinitionStore(tmp_path / "defs.db")

    def _private_dns(host: str, port: int) -> list[str]:
        if host == "rebind.example.com":
            return ["169.254.169.254"]
        if host == "internal.example.com":
            return ["10.20.30.40"]
        if host == "public.example.com":
            return ["93.184.216.34"]
        raise OSError("NXDOMAIN")

    updater = DefinitionUpdater(store, dns_resolver=_private_dns)

    with pytest.raises(UpdateError):
        updater.validate_remote_url("https://updates.example.com:8443/manifest.json")

    with pytest.raises(UpdateError):
        updater.validate_remote_url("https://rebind.example.com/manifest.json")

    with pytest.raises(UpdateError):
        updater.validate_remote_url("https://internal.example.com/manifest.json")

    with pytest.raises(UpdateError):
        updater.validate_remote_url("https://missing.example.com/manifest.json", strict_dns=True)

    assert (
        updater.validate_remote_url("https://public.example.com/manifest.json", strict_dns=True)
        == "https://public.example.com/manifest.json"
    )

    class _RebindRedirectSession:
        def get(self, url, **kwargs):
            class _R:
                status_code = 302
                headers = {"Location": "https://rebind.example.com/payload.json"}

                def close(self):
                    pass

            return _R()

    with pytest.raises(UpdateError):
        updater.fetch_and_apply(
            "https://public.example.com/manifest.json",
            session=_RebindRedirectSession(),
        )


def test_detector_error_fails_closed_and_is_never_cached_clean(tmp_path: Path):
    class _BrokenYaraLikeDetector(Detector):
        name = "broken_detector"
        version = "1.0.0"

        def inspect(self, context: FileContext) -> list[DetectionEvidence]:
            raise RuntimeError("runtime scan failure")

    sample = tmp_path / "doc.txt"
    sample.write_text("benign text")

    cache = ScanCache(tmp_path / "cache.db")
    engine = SentinelEngine(definition_store=DefinitionStore(tmp_path / "defs.db"), cache=cache)
    engine.register_detector(_BrokenYaraLikeDetector())

    res = engine.scan_file(sample, use_cache=True)
    assert res.status == FileOutcome.ERROR
    assert res.verdict == Verdict.UNKNOWN
    assert res.inspection_complete is False
    assert res.completeness == InspectionCompleteness.FAILED
    assert any("broken_detector" in err for err in res.detector_errors)
    assert cache.count() == 0


def test_archive_metadata_cap_size_mismatch_and_member_error_propagation(tmp_path: Path):
    scanner = ArchiveScanner()
    zip_path = tmp_path / "many.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for idx in range(12):
            zf.writestr(f"file_{idx}.txt", b"ok")
    zip_path.write_bytes(buf.getvalue())

    outcome = scanner.scan_zip(
        zip_path,
        inspect_file_fn=lambda path: [],
        max_entries=5,
    )
    assert outcome.limit_exceeded is not None

    # Corrupt central-directory declared uncompressed size so extracted length disagrees
    # (keep declared size <= 50x compressed size so size-mismatch check fires directly)
    corrupt_zip = tmp_path / "size_mismatch.zip"
    buf2 = io.BytesIO()
    with zipfile.ZipFile(buf2, "w") as zf:
        zf.writestr("payload.txt", b"actual-15-bytes")
    raw2 = bytearray(buf2.getvalue())
    cd_idx = raw2.find(b"PK\x01\x02")
    assert cd_idx != -1
    struct.pack_into("<I", raw2, cd_idx + 24, 50)
    corrupt_zip.write_bytes(bytes(raw2))
    bad_size_outcome = scanner.scan_zip(corrupt_zip, inspect_file_fn=lambda path: [])
    assert bad_size_outcome.corrupt_error is not None

    err_outcome = scanner.scan_zip(
        zip_path,
        inspect_file_fn=lambda path: ([], ["detector_crashed"]),
    )
    assert len(err_outcome.member_errors) >= 1
    assert scanner.map_non_clean_outcome(err_outcome) == FileOutcome.ERROR


def test_pe_malformed_headers_and_overlapping_sections_detected():
    buf = bytearray(1024)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF: 2 sections, OptSize=224
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 2, 0, 0, 0, 224, 0x0102)
    # Invalid Optional Header magic (0x9999)
    struct.pack_into("<H", buf, 0x98, 0x9999)
    bad_magic = parse_pe_bytes(bytes(buf))
    assert bad_magic.valid is False
    assert "optional header magic" in (bad_magic.malformed_reason or "").lower()

    # Valid magic with overlapping raw section extents
    struct.pack_into("<H", buf, 0x98, 0x010B)
    sec_off = 0x98 + 224
    buf[sec_off : sec_off + 5] = b".text"
    struct.pack_into("<II", buf, sec_off + 16, 256, 512)
    sec2_off = sec_off + 40
    buf[sec2_off : sec2_off + 5] = b".data"
    struct.pack_into("<II", buf, sec2_off + 16, 256, 600)
    overlap = parse_pe_bytes(bytes(buf))
    assert overlap.valid is False
    assert "overlap" in (overlap.malformed_reason or "").lower()


def test_traversal_streaming_and_cyclic_symlink_safety(tmp_path: Path):
    sub = tmp_path / "dir_a"
    sub.mkdir()
    f = sub / "item.txt"
    f.write_text("hello")
    if sys.platform != "win32":
        (sub / "cycle").symlink_to(tmp_path)

    discovered = list(iter_scan_targets([tmp_path]))
    regular = [d for d in discovered if d.direct_outcome is None]
    assert [d.path for d in regular] == [f]
    assert regular[0].inode is not None


def test_cache_invalidates_on_ttl_and_definition_counts(tmp_path: Path):
    from datetime import datetime, timedelta, timezone
    from sentinel.engine.models import FileScanResult

    cache_path = tmp_path / "cache.db"
    cache = ScanCache(cache_path, ttl_seconds=60)
    target = tmp_path / "cached.txt"
    target.write_text("clean content")
    sha = hashlib.sha256(b"clean content").hexdigest()
    st = os.lstat(target)

    cache.store(
        FileScanResult(
            path=target,
            status=FileOutcome.CLEAN,
            verdict=Verdict.CLEAN,
            file_type="text",
            size_bytes=st.st_size,
            sha256=sha,
            evidence=[],
            reason="clean",
            inspection_complete=True,
            file_identity_verified=True,
        ),
        mtime_ns=st.st_mtime_ns,
        engine_version="1.0.0",
        definition_version="1.0.0",
        policy_sig="sig-v1",
        device_id=int(st.st_dev),
        inode=int(st.st_ino),
    )
    assert (
        cache.lookup(
            path=target,
            size_bytes=st.st_size,
            mtime_ns=st.st_mtime_ns,
            sha256=sha,
            engine_version="1.0.0",
            definition_version="1.0.0",
            policy_sig="sig-v1",
            device_id=int(st.st_dev),
            inode=int(st.st_ino),
        )
        is not None
    )

    # Force cached row timestamp older than TTL
    import sqlite3

    expired_iso = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    with closing(sqlite3.connect(cache_path)) as conn:
        conn.execute("UPDATE scan_cache SET cached_at = ?", (expired_iso,))
        conn.commit()
    assert (
        cache.lookup(
            path=target,
            size_bytes=st.st_size,
            mtime_ns=st.st_mtime_ns,
            sha256=sha,
            engine_version="1.0.0",
            definition_version="1.0.0",
            policy_sig="sig-v1",
            device_id=int(st.st_dev),
            inode=int(st.st_ino),
        )
        is None
    )


def test_realtime_health_states_dirty_recovery_and_startup_reconcile(tmp_path: Path):
    rt = RealTimeProtection(
        queue_maxsize=8,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=tmp_path / "rt_recovery.db",
    )
    assert rt.get_health()["state"] == ProtectionHealth.STOPPED.value

    assert rt.enable() is True
    try:
        assert rt.get_health()["state"] == ProtectionHealth.ACTIVE.value

        overflow_dir = tmp_path / "overflow"
        overflow_dir.mkdir()
        for idx in range(20):
            (overflow_dir / f"burst_{idx}.txt").write_text(f"payload {idx}")
        for idx in range(20):
            rt._handle_file_event(overflow_dir / f"burst_{idx}.txt", "created")

        assert rt.get_statistics()["dropped_events"] > 0
        # Wait for dequeued work to finish too: Queue.empty() is true as soon
        # as the worker takes an item, not when its scan has completed.
        deadline = time.monotonic() + 30.0
        health = rt.get_health()
        while time.monotonic() < deadline:
            if rt._event_queue.unfinished_tasks == 0:
                rt.reconcile_dirty_directories()
                health = rt.get_health()
                if health["state"] == ProtectionHealth.ACTIVE.value:
                    break
            time.sleep(0.02)
        assert health["state"] == ProtectionHealth.ACTIVE.value, (
            f"Real-time protection did not recover after queue overflow: {health}"
        )

        # Startup reconciliation catches recently written file in specified folder
        recent_file = overflow_dir / "startup_check.txt"
        recent_file.write_text("clean startup file")
        count = rt.reconcile_startup(max_files=50, recent_seconds=60.0, dirs=[overflow_dir])
        assert count >= 1

        # Symlink rejected by identity check
        if sys.platform != "win32":
            link = overflow_dir / "sym.txt"
            link.symlink_to(recent_file)
            assert rt._stat_regular_identity(link) is None
    finally:
        assert rt.disable() is True
        assert rt.get_health()["state"] == ProtectionHealth.STOPPED.value
