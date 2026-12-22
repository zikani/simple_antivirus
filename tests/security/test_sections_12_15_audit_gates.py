"""Regression tests for plan.md Sections 12–15 stability, completeness, intelligence, and WSC gates."""

from __future__ import annotations

import struct
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from sentinel.engine.errors import ValidationError
from sentinel.engine.integrations.protection_health import aggregate_protection_health
from sentinel.engine.integrations.windows_security_center import (
    SecurityCenterError,
    WSCLifecycleManager,
    WSCLifecycleState,
)
from sentinel.engine.integrations.windows_service import (
    NativeServiceTransport,
    UnixDomainServiceTransport,
    Win32NamedPipeTransport,
    WindowsNamedPipeClient,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.validator import (
    analyze_definition_sources,
    lint_yara_rule_structure,
    validate_contextual_indicator,
    validate_definition_entry,
)
from sentinel.engine.models import (
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    Verdict,
)
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import RecoverableQuarantineService
from sentinel.engine.scanning.archive.base import ArchiveScanContext, ResourceBudget
from sentinel.engine.scanning.archive.sevenzip_plugin import SevenZipArchivePlugin
from sentinel.engine.scanning.cache import ScanCache
from sentinel.engine.scanning.workers import (
    get_pipeline_backpressure_metrics,
    reset_pipeline_backpressure_metrics,
    run_bounded_pipeline,
)


def _encode_7z_uint64(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    raise NotImplementedError("Helper supports values < 128")


def _build_7z_file(next_header: bytes) -> bytes:
    next_crc = zlib.crc32(next_header) & 0xFFFFFFFF
    tail = struct.pack("<QQI", 0, len(next_header), next_crc)
    start_crc = zlib.crc32(tail) & 0xFFFFFFFF
    sig_hdr = b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + struct.pack("<I", start_crc) + tail
    return sig_hdr + next_header


def test_docs_reconcile_ksa_audit_findings() -> None:
    root = Path(__file__).resolve().parents[2]
    req = (root / "docs" / "kernel" / "DRIVER_REQUIREMENTS.md").read_text(encoding="utf-8")
    tm = (root / "docs" / "kernel" / "THREAT_MODEL.md").read_text(encoding="utf-8")

    assert "IRP_MJ_WRITE" in req and "IRP_MJ_WRITE" in tm
    assert "SentinelMfVerdictCache" in req and "SentinelMfVerdictCache" in tm
    assert "26 `ExAcquireFastMutex`" in req
    assert "3 sites (lines 179, 254, 505)" in req
    assert "4 `FltGetFileNameInformation` sites" in req
    assert "SENTINEL_MF_MODE_TELEMETRY_ONLY" in req and "SENTINEL_MF_MODE_TELEMETRY_ONLY" in tm
    assert "TBD_MICROSOFT_ASSIGNED_ALTITUDE" in req


def test_wsc_lifecycle_state_machine_and_unimplemented_write_boundary() -> None:
    mgr = WSCLifecycleManager()
    assert mgr.state == WSCLifecycleState.NOT_REGISTERED

    # Invalid jump directly to REGISTERED must fail
    with pytest.raises(SecurityCenterError):
        mgr.transition(
            WSCLifecycleState.REGISTERED,
            definitions_current=True,
            realtime_running=True,
            driver_loaded=True,
            fault_injection_passed=True,
        )

    # attempt_register hits the intentionally unimplemented OS write boundary cleanly
    snap_attempt = mgr.attempt_register()
    assert snap_attempt.state == WSCLifecycleState.NOT_REGISTERED
    assert snap_attempt.last_error and "unimplemented" in snap_attempt.last_error.lower()

    with pytest.raises(NotImplementedError):
        mgr._write_wsc_registration(register=True)

    # Valid path: NOT_REGISTERED -> PENDING
    mgr.transition(WSCLifecycleState.PENDING)
    assert mgr.state == WSCLifecycleState.PENDING

    # Health gate blocks REGISTERED when driver or fault-injection checks are missing
    with pytest.raises(SecurityCenterError):
        mgr.transition(
            WSCLifecycleState.REGISTERED,
            definitions_current=True,
            realtime_running=True,
            driver_loaded=False,
            fault_injection_passed=True,
        )

    # Healthy transition: PENDING -> REGISTERED -> HEALTH_REPORTING -> DEREGISTERING -> NOT_REGISTERED
    mgr.transition(
        WSCLifecycleState.REGISTERED,
        definitions_current=True,
        realtime_running=True,
        driver_loaded=True,
        fault_injection_passed=True,
    )
    assert mgr.state == WSCLifecycleState.REGISTERED

    mgr.transition(
        WSCLifecycleState.HEALTH_REPORTING,
        definitions_current=True,
        realtime_running=True,
        driver_loaded=True,
        fault_injection_passed=True,
    )
    assert mgr.state == WSCLifecycleState.HEALTH_REPORTING

    # Orphan detection when service stops while WMI/provider key remains
    reconciled = mgr.reconcile_observed_state(
        wmi_visible=True,
        provider_key_present=True,
        service_running=False,
    )
    assert reconciled.orphan_detected is True
    assert reconciled.state == WSCLifecycleState.DEREGISTERING

    # Deregistration with residual keys flags orphan; clean deregister clears to NOT_REGISTERED
    residual = mgr.deregister(residual_keys_present=True)
    assert residual.orphan_detected is True
    assert residual.state == WSCLifecycleState.DEREGISTERING

    clean = mgr.deregister(residual_keys_present=False)
    assert clean.orphan_detected is False
    assert clean.state == WSCLifecycleState.NOT_REGISTERED


def test_scan_cache_concurrent_wal_reads_and_selective_wal_stores(tmp_path: Path) -> None:
    cache = ScanCache(tmp_path / "scan_cache.db")
    try:
        assert cache.journal_mode in ("wal", "delete")
        # Seed 20 cache entries
        sample_hashes = []
        for idx in range(20):
            digest = f"{idx:064x}"
            sample_hashes.append(digest)
            p = tmp_path / f"f_{idx}.bin"
            res = FileScanResult(
                path=p,
                status=FileOutcome.CLEAN,
                verdict=Verdict.CLEAN,
                file_type="text",
                size_bytes=10 + idx,
                sha256=digest,
                evidence=[],
                reason="ok",
                inspection_complete=True,
                completeness=InspectionCompleteness.COMPLETE,
                file_identity_verified=True,
                snapshot_consistent=True,
            )
            cache.store(
                res,
                mtime_ns=100 + idx,
                engine_version="1.3.3",
                definition_version="1.3.4",
                policy_sig="p1",
            )

        errors: list[BaseException] = []

        def _reader(worker_id: int) -> int:
            hits = 0
            try:
                for i in range(40):
                    idx = (worker_id + i) % 20
                    found = cache.lookup(
                        path=tmp_path / f"f_{idx}.bin",
                        size_bytes=10 + idx,
                        mtime_ns=100 + idx,
                        sha256=sample_hashes[idx],
                        engine_version="1.3.3",
                        definition_version="1.3.4",
                        policy_sig="p1",
                    )
                    if found is not None:
                        hits += 1
            except BaseException as exc:
                errors.append(exc)
            return hits

        with ThreadPoolExecutor(max_workers=6) as pool:
            counts = list(pool.map(_reader, range(6)))

        assert not errors
        assert sum(counts) == 6 * 40
        assert cache.stats()["journal_mode"] == cache.journal_mode
    finally:
        cache.close()

    # Selective WAL enabled and schema license column migrated on DefinitionStore
    defs = DefinitionStore(tmp_path / "defs.db")
    audit = ResponseAuditLog(tmp_path / "audit.db")
    quar = RecoverableQuarantineService(tmp_path / "vault")
    for store in (defs, audit, quar):
        conn = store._connect()
        try:
            mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            assert mode in ("wal", "delete")
        finally:
            conn.close()

    conn = defs._connect()
    try:
        sha_cols = {r["name"] for r in conn.execute("PRAGMA table_info(sha256_definitions)").fetchall()}
        yara_cols = {r["name"] for r in conn.execute("PRAGMA table_info(yara_definitions)").fetchall()}
        assert "license" in sha_cols
        assert "license" in yara_cols
    finally:
        conn.close()


def test_sevenzip_all_unsupported_branches_never_return_clean(tmp_path: Path) -> None:
    plugin = SevenZipArchivePlugin()

    def _run_7z(next_header: bytes, name: str) -> FileOutcome | None:
        p = tmp_path / f"{name}.7z"
        p.write_bytes(_build_7z_file(next_header))
        budget = ResourceBudget(depth=1, max_depth=3, max_entries=10, max_expanded_bytes=1024 * 1024)
        ctx = ArchiveScanContext(
            inspect_file_fn=lambda _p: None,
            scan_nested_fn=lambda _p, _b: None,
            budget=budget,
        )
        outcome = plugin.scan(p, ctx)
        assert outcome.partial_scan is True
        assert outcome.unsupported_reason
        return outcome.to_file_outcome()

    # 1. External folder stream reference (external = 1)
    ext_folder = (
        b"\x01\x04\x07\x0B\x01\x01\x00"
    )
    assert _run_7z(ext_folder, "ext_folder") == FileOutcome.UNSUPPORTED

    # 2. Multi-coder stacked pipeline (num_coders = 2)
    multi_coder = (
        b"\x01\x04\x07\x0B\x01\x00\x02"
        + b"\x01\x00"  # coder 1: copy
        + b"\x01\x00"  # coder 2: copy
        + b"\x0C\x04\x00\x00"
    )
    assert _run_7z(multi_coder, "multi_coder") == FileOutcome.UNSUPPORTED

    # 3. External filenames (prop_id 0x11, external = 1)
    ext_names = (
        b"\x01\x05\x01\x11\x02\x01\x00\x00\x00"
    )
    assert _run_7z(ext_names, "ext_names") == FileOutcome.UNSUPPORTED

    # 4. Unsupported codec ID (0x04\x01\x08 — Deflate unsupported in minimal 7z plugin)
    # Build minimal kHeader -> kMainStreamsInfo (kPackInfo + kUnpackInfo) -> kEnd
    unsupported_codec = (
        b"\x01\x04"
        + b"\x06\x00\x01\x09\x04\x00"  # kPackInfo: pack_pos=0, num_pack=1, size=4
        + b"\x07\x0B\x01\x00\x01"      # kUnpackInfo: kFolder, num_folders=1, external=0, num_coders=1
        + b"\x03\x04\x01\x08"          # codec_id len=3: Deflate
        + b"\x0C\x04\x00\x00"          # kCodersUnpackSize=4, end unpack, end streams
        + b"\x00"
    )
    p = tmp_path / "deflate.7z"
    p.write_bytes(_build_7z_file(unsupported_codec) + b"abcd")
    # Put pack payload BEFORE next_header (at offset 32)
    payload = b"abcd"
    next_crc = zlib.crc32(unsupported_codec) & 0xFFFFFFFF
    tail = struct.pack("<QQI", len(payload), len(unsupported_codec), next_crc)
    start_crc = zlib.crc32(tail) & 0xFFFFFFFF
    p.write_bytes(b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", start_crc) + tail + payload + unsupported_codec)
    budget = ResourceBudget(depth=1, max_depth=3, max_entries=10, max_expanded_bytes=1024 * 1024)
    ctx = ArchiveScanContext(inspect_file_fn=lambda _p: None, scan_nested_fn=lambda _p, _b: None, budget=budget)
    codec_outcome = plugin.scan(p, ctx)
    assert codec_outcome.partial_scan is True
    assert codec_outcome.to_file_outcome() == FileOutcome.UNSUPPORTED


def test_native_service_transports_override_and_pipeline_backpressure_exposed(tmp_path: Path) -> None:
    transport_factories = (
        (Win32NamedPipeTransport, lambda: Win32NamedPipeTransport()),
        (UnixDomainServiceTransport, lambda: UnixDomainServiceTransport(tmp_path / "svc.sock")),
        (WindowsNamedPipeClient, lambda: WindowsNamedPipeClient()),
    )
    for cls, factory in transport_factories:
        assert issubclass(cls, NativeServiceTransport)
        for method in ("connect", "close", "exchange"):
            assert callable(getattr(cls, method))
        inst = factory()
        assert hasattr(inst, "close")
        inst.close()

    reset_pipeline_backpressure_metrics()
    results = list(run_bounded_pipeline(range(12), lambda x: x * 2, max_workers=2, queue_maxsize=2))
    assert sorted(results) == [x * 2 for x in range(12)]
    bp = get_pipeline_backpressure_metrics()
    assert bp["last_queue_capacity"] == 2
    assert "queue_full_events" in bp and "backpressure_waits" in bp

    status = aggregate_protection_health(include_windows_diagnostics=False)
    assert "pipeline_backpressure" in status.to_dict()


def test_intelligence_quality_gates_license_yara_lint_context_and_overlap() -> None:
    entry = validate_definition_entry(
        {
            "sha256": "a" * 64,
            "source": "Unit42",
            "license": "MIT",
            "added_at": "2026-12-01T00:00:00Z",
        }
    )
    assert entry["license"] == "MIT"

    broad_single = """
    rule BroadSingle {
        meta:
            source = "test"
        strings:
            $a = "cmd"
        condition:
            $a
    }
    """
    assert lint_yara_rule_structure("BroadSingle", broad_single)

    broad_any = """
    rule BroadAny {
        meta:
            source = "test"
        strings:
            $a = "exe"
            $b = "powershell_encoded"
        condition:
            any of them
    }
    """
    assert lint_yara_rule_structure("BroadAny", broad_any)

    reviewed_exception = """
    rule ReviewedShort {
        meta:
            source = "Sentinel"
            review_status = "verified"
            rationale = "Narrow lab test signature reviewed manually."
        strings:
            $a = "mz!"
        condition:
            $a
    }
    """
    assert lint_yara_rule_structure("ReviewedShort", reviewed_exception) == []

    # Contextual indicators enforce weak_context by default
    ctx_ok = validate_contextual_indicator(
        {"kind": "command", "value": "powershell -enc", "source": "Sentinel", "license": "GPL-3.0"}
    )
    assert ctx_ok["strength"] == "weak_context"
    assert ctx_ok["license"] == "GPL-3.0"

    with pytest.raises(ValidationError):
        validate_contextual_indicator(
            {
                "kind": "command",
                "value": "powershell -enc",
                "source": "Sentinel",
                "strength": "strong_malicious",
            }
        )

    # Source overlap & freshness report
    report = analyze_definition_sources(
        {
            "verified_definitions": [
                {"sha256": "1" * 64, "source": "A", "license": "MIT", "added_at": "2026-12-20T00:00:00Z"},
                {"sha256": "1" * 64, "source": "B", "license": "CC0", "added_at": "2026-12-21T00:00:00Z"},
                {"sha256": "2" * 64, "source": "B", "added_at": "2026-12-22T00:00:00Z"},
            ]
        }
    )
    assert report["total_entries"] == 3
    assert report["unique_entries"] == 2
    assert report["duplicate_entries"] == 1
    assert report["sources"]["A"]["has_license"] == 1
    assert report["sources"]["B"]["duplicates"] == 1
    assert report["sources"]["B"]["unique"] == 1
    assert report["sources"]["B"]["newest_age_days"] is not None
