"""Comprehensive audit remediation verification suite (SA-01, SA-02, SA-03, Quarantine/Recovery, Verdict Matrix, HTTP IPC & Signed Updater)."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import time
import zipfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import EngineConfig
from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.errors import (
    RollbackProtectionError,
    SignatureVerificationError,
    UpdateError,
    ValidationError,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.updater import DefinitionUpdater
from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    InspectionCompleteness,
    ProtectionState,
    ScanRequest,
    Verdict,
)
from sentinel.engine.orchestrator import (
    DetectorQueueFullError,
    ScanOrchestrator,
    _DaemonTimeoutExecutor,
    get_global_stuck_worker_count,
)
from sentinel.engine.response.quarantine import (
    QuarantineIntegrityError,
    QuarantineState,
    RecoverableQuarantineService,
)
from sentinel.engine.response.recovery import reconcile_incomplete
from sentinel.engine.scanning.cache import ScanCache
from sentinel.service.server import MAX_REQUEST_BODY_BYTES, SentinelLocalService


class IsolatedKillableDetector(BaseDetector):
    """Module-level picklable detector executed inside a killable spawned worker process."""

    detector_id = "test.isolated_killable"
    name = "IsolatedKillable"
    version = "1.0.0"
    process_isolated = True

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if context.path.name.startswith("hang_"):
            time.sleep(30.0)
        if b"ISOLATED_MALWARE_MARKER" in (context.header or b""):
            return [
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="Isolated_Marker",
                    category="malware",
                    strength=EvidenceStrength.DEFINITIVE,
                    description="Matched in isolated worker process",
                    file_hash=context.sha256,
                )
            ]
        return []


class _BlockingDetector(BaseDetector):
    def __init__(self, det_id: str, gate: threading.Event) -> None:
        self.detector_id = det_id
        self.name = det_id
        self.version = "1.0.0"
        self._gate = gate

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        self._gate.wait(timeout=30.0)
        return []


class _SelectiveHungDetector(BaseDetector):
    def __init__(self, det_id: str, gate: threading.Event, hang_prefix: str = "hung_") -> None:
        self.detector_id = det_id
        self.name = det_id
        self.version = "1.0.0"
        self._gate = gate
        self._hang_prefix = hang_prefix

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if context.path.name.startswith(self._hang_prefix):
            self._gate.wait(timeout=30.0)
        return []


class _CrashDetector(BaseDetector):
    detector_id = "test.crash"
    name = "CrashDetector"
    version = "1.0.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        raise RuntimeError("Simulated detector crash")


class _FailInitDetector(BaseDetector):
    detector_id = "test.fail_init"
    name = "FailInitDetector"
    version = "1.0.0"

    def initialize(self) -> None:
        raise RuntimeError("Simulated detector init failure")

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        return []


class _CancellingDetector(BaseDetector):
    detector_id = "test.cancelling"
    name = "CancellingDetector"
    version = "1.0.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if context.cancellation_token is not None:
            context.cancellation_token.cancel()
        return []


class _MutatingDetector(BaseDetector):
    detector_id = "test.mutator"
    name = "MutatingDetector"
    version = "1.0.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        context.path.write_bytes(b"mutated-on-disk-mid-scan")
        return []


class _HealthyGuardDetector(BaseDetector):
    detector_id = "test.healthy_guard"
    name = "HealthyGuardDetector"
    version = "1.0.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        return []


def _make_minimal_engine(
    tmp_path: Path, detectors: list[BaseDetector], *, max_workers: int = 2
) -> SentinelEngine:
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.3.4")
    store.add_sha256_definition(
        {
            "sha256": hashlib.sha256(b"audit-seed-marker").hexdigest(),
            "category": "test_artifact",
            "family": "AuditSeed",
            "source": "AuditFixture",
            "identifier": "Audit_Seed_01",
            "version": "1.3.4",
            "review_status": "verified",
            "added_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    cache = ScanCache(tmp_path / "cache.db")
    cfg = EngineConfig(default_max_workers=max_workers)
    return SentinelEngine(
        config=cfg,
        definition_store=store,
        cache=cache,
        detectors=detectors,
        system_exclusions=[],
    )


# ---------------------------------------------------------------------------
# SA-01: Bounded admission, hung detector short-circuit & recovery, process kill
# ---------------------------------------------------------------------------


def test_sa01_bounded_executor_admission_hung_short_circuit_and_recovery() -> None:
    gate = threading.Event()
    executor = _DaemonTimeoutExecutor(max_workers=2, max_queue_size=4)
    try:
        # Fill all 2 workers with 2 distinct hung detector IDs so queue saturation triggers cleanly
        with pytest.raises(TimeoutError):
            executor.run(lambda: gate.wait(timeout=10.0), timeout=0.05, detector_id="det_a")
        with pytest.raises(TimeoutError):
            executor.run(lambda: gate.wait(timeout=10.0), timeout=0.05, detector_id="det_b")

        # Resubmitting an already-hung detector_id fails immediately without consuming queue slots
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            executor.run(lambda: gate.wait(timeout=10.0), timeout=5.0, detector_id="det_a")
        assert time.monotonic() - t0 < 0.2

        # Submit many concurrent unrelated calls; bounded queue cap (4) stops unbounded accumulation
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _submit_extra(idx: int) -> None:
            try:
                executor.run(
                    lambda: time.sleep(0.5),
                    timeout=0.04,
                    detector_id=f"other_{idx}",
                )
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        callers = [threading.Thread(target=_submit_extra, args=(i,)) for i in range(16)]
        for t in callers:
            t.start()
        for t in callers:
            t.join(timeout=2.0)

        tel = executor.telemetry()
        assert tel["queue_depth"] <= 4
        assert tel["rejected_tasks"] >= 1
        assert any(isinstance(e, DetectorQueueFullError) for e in errors)

        # Unblock everything and verify hung_detector_ids clears automatically -> clean recovery
        gate.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not executor.telemetry()["hung_detector_ids"]:
                break
            time.sleep(0.02)

        assert executor.telemetry()["hung_detector_ids"] == []
        assert executor.run(lambda: ["ok"], timeout=0.5, detector_id="det_a") == ["ok"]
    finally:
        gate.set()
        executor.shutdown(join_timeout=0.5)


def test_sa01_single_hung_detector_preserves_healthy_workers_and_never_returns_clean(
    tmp_path: Path,
) -> None:
    gate = threading.Event()
    hung = _SelectiveHungDetector("SelectiveHung", gate)
    engine = _make_minimal_engine(tmp_path, [hung], max_workers=2)
    try:
        trigger = tmp_path / "hung_trigger.txt"
        trigger.write_text("trigger hang", encoding="utf-8")
        benign = tmp_path / "normal.txt"
        benign.write_text("benign file", encoding="utf-8")

        res_hung = engine.scan_file(trigger, use_cache=False, detector_timeout_seconds=0.06)
        assert res_hung.inspection_complete is False
        assert res_hung.status == FileOutcome.ERROR
        assert res_hung.verdict == Verdict.UNKNOWN

        # Second scan on hung file while first is still wedged fails fast cleanly without clean verdict
        t0 = time.monotonic()
        res_fast_fail = engine.scan_file(trigger, use_cache=False, detector_timeout_seconds=2.0)
        assert time.monotonic() - t0 < 0.3
        assert res_fast_fail.inspection_complete is False
        assert res_fast_fail.status == FileOutcome.ERROR

        # Release gate and verify detector auto-recovers on next scan
        gate.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not engine.get_executor_telemetry()["hung_detector_ids"]:
                break
            time.sleep(0.02)
        res_recovered = engine.scan_file(benign, use_cache=False, detector_timeout_seconds=1.0)
        assert res_recovered.inspection_complete is True
        assert res_recovered.status == FileOutcome.CLEAN
    finally:
        gate.set()
        engine.shutdown(join_timeout=0.5)


def test_sa01_process_isolated_detector_is_killed_on_timeout_and_stays_usable(
    tmp_path: Path,
) -> None:
    det = IsolatedKillableDetector()
    engine = _make_minimal_engine(tmp_path, [det], max_workers=2)
    try:
        hang_file = tmp_path / "hang_sample.bin"
        hang_file.write_bytes(b"hello")
        mal_file = tmp_path / "bad_sample.bin"
        mal_file.write_bytes(b"ISOLATED_MALWARE_MARKER")

        res_timeout = engine.scan_file(
            hang_file,
            use_cache=False,
            detector_timeout_seconds=0.6,
        )
        assert res_timeout.inspection_complete is False
        assert res_timeout.status == FileOutcome.ERROR
        assert res_timeout.verdict == Verdict.UNKNOWN

        tel = engine.get_executor_telemetry()
        assert tel["killed_isolated_processes"] >= 1
        assert tel["active_isolated_processes"] == 0

        res_ok = engine.scan_file(
            mal_file,
            use_cache=False,
            detector_timeout_seconds=5.0,
        )
        assert res_ok.inspection_complete is True
        assert res_ok.status == FileOutcome.MALICIOUS
    finally:
        engine.shutdown(join_timeout=0.5)


# ---------------------------------------------------------------------------
# SA-02: Bounded executor shutdown, stuck worker telemetry, & cycle cap
# ---------------------------------------------------------------------------


def test_sa02_bounded_shutdown_stuck_telemetry_and_repeated_cycle_cap(
    tmp_path: Path,
) -> None:
    gates: list[threading.Event] = []
    try:
        baseline_stuck = get_global_stuck_worker_count()
        for cycle in range(16):
            gate = threading.Event()
            gates.append(gate)
            sub_dir = tmp_path / f"cycle_{cycle}"
            sub_dir.mkdir(parents=True, exist_ok=True)
            engine = _make_minimal_engine(
                sub_dir,
                [_HealthyGuardDetector(), _BlockingDetector(f"blocker_{cycle}", gate)],
                max_workers=2,
            )
            sample = sub_dir / "item.txt"
            sample.write_text("data", encoding="utf-8")

            res = engine.scan_file(sample, use_cache=False, detector_timeout_seconds=0.04)
            assert res.inspection_complete is False
            assert res.status == FileOutcome.ERROR

            health = engine.get_protection_health()
            if engine.get_executor_telemetry()["stuck_workers"] > 0:
                assert health.state == ProtectionState.DEGRADED
                assert health.stuck_detector_workers >= 1

            t0 = time.monotonic()
            shutdown_tel = engine.shutdown(join_timeout=0.05)
            elapsed = time.monotonic() - t0
            assert elapsed < 0.5, f"Shutdown hung ({elapsed:.2f}s)"
            assert shutdown_tel["closed"] is True
            if cycle == 0:
                assert shutdown_tel["stuck_workers"] >= 1
                assert shutdown_tel["stuck_workers_at_shutdown"] >= 1

        # Global stuck worker ceiling must prevent unbounded thread growth across repeated cycles
        current_global = get_global_stuck_worker_count()
        assert current_global <= baseline_stuck + 14
    finally:
        for g in gates:
            g.set()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if get_global_stuck_worker_count() == 0:
                break
            time.sleep(0.02)


# ---------------------------------------------------------------------------
# SA-03: Authoritative definitions inventory, provenance, schema & doc parity
# ---------------------------------------------------------------------------


def test_sa03_definitions_validator_checks_schema_uniqueness_provenance_and_docs() -> None:
    from scripts.validate_definitions import check_or_sync_docs, validate_definitions_file

    report = validate_definitions_file(
        Path("data/signatures.json"),
        expected_version="1.3.4",
        min_hashes=57207,
        min_yara=483,
        min_contextual=433,
        compile_yara=True,
    )
    assert report.version == "1.3.4"
    assert report.schema_version == "2.0"
    assert report.verified_hashes >= 57207
    assert report.yara_rules >= 483
    assert report.contextual_indicators == 433
    assert report.yara_batch_compiled is True
    assert check_or_sync_docs(report, sync=False) == []


# ---------------------------------------------------------------------------
# End-to-end Quarantine & Recovery Failure Injection Matrix
# ---------------------------------------------------------------------------


def test_quarantine_recovery_failure_injection_matrix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) Crash before payload commit -> source intact, no DB row, no .quar file
    v1 = tmp_path / "v1"
    q1 = RecoverableQuarantineService(v1)
    src1 = tmp_path / "m1.bin"
    payload1 = b"MALWARE_PAYLOAD_1"
    src1.write_bytes(payload1)

    with monkeypatch.context() as mp:
        def _boom(*_args: Any, **_kwargs: Any) -> bytes:
            raise OSError("Simulated crash before payload commit")

        mp.setattr(q1, "_encode_payload", _boom)
        with pytest.raises(Exception):
            q1.isolate(src1, reason="test")
    assert src1.exists() and src1.read_bytes() == payload1
    assert q1.list_entries(active_only=False) == []
    assert list(v1.glob("*.quar")) == []

    # 2) Orphaned .quar.tmp left on disk before DB commit + PENDING with no .quar
    v2 = tmp_path / "v2"
    q2 = RecoverableQuarantineService(v2)
    orphan_tmp = v2 / "orphan.quar.tmp"
    orphan_tmp.write_bytes(b"half-written-staging")
    src2 = tmp_path / "m2.bin"
    src2.write_bytes(b"MALWARE_PAYLOAD_2")

    pending_id = "pending-no-quar"
    sha2 = hashlib.sha256(b"MALWARE_PAYLOAD_2").hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    hmac2 = q2._compute_metadata_hmac(
        entry_id=pending_id,
        original_path=str(src2),
        storage_path=str(v2 / f"{pending_id}.quar"),
        filename=src2.name,
        sha256=sha2,
        size_bytes=len(b"MALWARE_PAYLOAD_2"),
        verdict="malicious",
        encrypted=True,
    )
    with closing(q2._connect()) as conn:
        conn.execute(
            """
            INSERT INTO quarantine_entries (
                entry_id, original_path, storage_path, filename, sha256, size_bytes,
                verdict, reason, evidence_json, state, encrypted, created_at, updated_at, metadata_hmac
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pending_id,
                str(src2),
                str(v2 / f"{pending_id}.quar"),
                src2.name,
                sha2,
                len(b"MALWARE_PAYLOAD_2"),
                "malicious",
                "crash after DB PENDING",
                "[]",
                QuarantineState.PENDING.value,
                1,
                now,
                now,
                hmac2,
            ),
        )
        conn.commit()

    rep2 = reconcile_incomplete(q2)
    assert not orphan_tmp.exists()
    assert src2.exists()  # source preserved on incomplete isolate
    assert rep2.cleaned_incomplete >= 1
    assert q2.get_entry(pending_id).state == QuarantineState.FAILED

    # 3) Crash after .quar committed (STORED) BEFORE source unlink -> verifies & completes unlink -> VERIFIED
    v3 = tmp_path / "v3"
    q3 = RecoverableQuarantineService(v3)
    src3 = tmp_path / "m3.bin"
    src3.write_bytes(b"MALWARE_PAYLOAD_3")
    e3 = q3.isolate(src3, reason="keep-then-crash", remove_source=False)
    q3._set_state(e3.entry_id, QuarantineState.STORED)
    rep3 = reconcile_incomplete(q3)
    assert rep3.promoted_verified == 1
    assert not src3.exists()
    assert q3.get_entry(e3.entry_id).state == QuarantineState.VERIFIED

    # 4) STORED entry with corrupted .quar payload -> cleans broken .quar, leaves source intact, marks FAILED
    v4 = tmp_path / "v4"
    q4 = RecoverableQuarantineService(v4)
    src4 = tmp_path / "m4.bin"
    src4.write_bytes(b"MALWARE_PAYLOAD_4")
    e4 = q4.isolate(src4, reason="corrupt-stor", remove_source=False)
    q4._set_state(e4.entry_id, QuarantineState.STORED)
    Path(e4.storage_path).write_bytes(b"CORRUPTED_CIPHERTEXT")
    rep4 = reconcile_incomplete(q4)
    assert rep4.cleaned_incomplete >= 1
    assert src4.exists()
    assert not Path(e4.storage_path).exists()
    assert q4.get_entry(e4.entry_id).state == QuarantineState.FAILED

    # 5) RESTORE_PENDING crashes BEFORE destination written -> reverts to VERIFIED, never marks RESTORED
    v5 = tmp_path / "v5"
    q5 = RecoverableQuarantineService(v5)
    src5 = tmp_path / "m5.bin"
    payload5 = b"MALWARE_PAYLOAD_5"
    src5.write_bytes(payload5)
    e5 = q5.isolate(src5, reason="restore-crash-before-write", remove_source=True)
    q5._set_state(e5.entry_id, QuarantineState.RESTORE_PENDING)
    rep5 = reconcile_incomplete(q5)
    assert rep5.finalized_restored == 0
    assert rep5.promoted_verified == 1
    assert q5.get_entry(e5.entry_id).state == QuarantineState.VERIFIED
    # Subsequent verified restore succeeds cleanly
    assert q5.restore(e5.entry_id).read_bytes() == payload5

    # 6) RESTORE_PENDING with corrupt/unverified bytes on destination -> NEVER marks RESTORED
    v6 = tmp_path / "v6"
    q6 = RecoverableQuarantineService(v6)
    src6 = tmp_path / "m6.bin"
    src6.write_bytes(b"MALWARE_PAYLOAD_6")
    e6 = q6.isolate(src6, reason="restore-partial-write", remove_source=True)
    q6._set_state(e6.entry_id, QuarantineState.RESTORE_PENDING)
    src6.write_bytes(b"TRUNCATED")
    rep6 = reconcile_incomplete(q6)
    assert rep6.finalized_restored == 0
    assert q6.get_entry(e6.entry_id).state == QuarantineState.VERIFIED

    # 7) RESTORE_PENDING with tampered metadata HMAC even if destination hash matches forged sha256 -> REFUSES RESTORED
    v7 = tmp_path / "v7"
    q7 = RecoverableQuarantineService(v7)
    src7 = tmp_path / "m7.bin"
    forged_bytes = b"UNVERIFIED_FORGED_BYTES"
    src7.write_bytes(b"ORIGINAL_7")
    e7 = q7.isolate(src7, reason="tampered-meta", remove_source=True)
    forged_sha = hashlib.sha256(forged_bytes).hexdigest()
    src7.write_bytes(forged_bytes)
    with closing(q7._connect()) as conn:
        conn.execute(
            "UPDATE quarantine_entries SET state = ?, sha256 = ?, size_bytes = ?, metadata_hmac = ? WHERE entry_id = ?",
            (
                QuarantineState.RESTORE_PENDING.value,
                forged_sha,
                len(forged_bytes),
                "0" * 64,
                e7.entry_id,
            ),
        )
        conn.commit()
    rep7 = reconcile_incomplete(q7)
    assert rep7.finalized_restored == 0
    assert rep7.marked_failed == 1
    assert q7.get_entry(e7.entry_id).state == QuarantineState.FAILED

    # 8) RESTORE_PENDING AFTER verified bytes + valid HMAC written before .quar unlink -> marks RESTORED
    v8 = tmp_path / "v8"
    q8 = RecoverableQuarantineService(v8)
    src8 = tmp_path / "m8.bin"
    payload8 = b"MALWARE_PAYLOAD_8"
    src8.write_bytes(payload8)
    e8 = q8.isolate(src8, reason="restore-post-write", remove_source=True)
    src8.write_bytes(payload8)
    q8._set_state(e8.entry_id, QuarantineState.RESTORE_PENDING)
    rep8 = reconcile_incomplete(q8)
    assert rep8.finalized_restored == 1
    assert q8.get_entry(e8.entry_id).state == QuarantineState.RESTORED
    assert not Path(e8.storage_path).exists()


# ---------------------------------------------------------------------------
# Incomplete-Scan Verdict Matrix (Never CLEAN)
# ---------------------------------------------------------------------------


def test_incomplete_scan_verdict_matrix_never_returns_clean(tmp_path: Path) -> None:
    clean_bytes = b"clean benign content"

    # Case 1: Detector exception -> ERROR, UNKNOWN, incomplete
    e_crash = _make_minimal_engine(tmp_path / "c1", [_CrashDetector()])
    f1 = tmp_path / "c1_file.txt"
    f1.write_bytes(clean_bytes)
    r1 = e_crash.scan_file(f1, use_cache=False)
    assert r1.inspection_complete is False
    assert r1.status == FileOutcome.ERROR
    assert r1.verdict == Verdict.UNKNOWN
    e_crash.shutdown()

    # Case 2: Detector initialize() failure -> ERROR, UNKNOWN, incomplete
    e_init = _make_minimal_engine(tmp_path / "c2", [_FailInitDetector()])
    f2 = tmp_path / "c2_file.txt"
    f2.write_bytes(clean_bytes)
    r2 = e_init.scan_file(f2, use_cache=False)
    assert r2.inspection_complete is False
    assert r2.status == FileOutcome.ERROR
    assert r2.verdict == Verdict.UNKNOWN
    e_init.shutdown()

    # Case 3: Mid-scan cancellation -> CANCELLED, UNKNOWN, incomplete
    e_cancel = _make_minimal_engine(tmp_path / "c3", [_CancellingDetector()])
    f3 = tmp_path / "c3_file.txt"
    f3.write_bytes(clean_bytes)
    r3 = e_cancel.scan_file(f3, use_cache=False)
    assert r3.inspection_complete is False
    assert r3.status == FileOutcome.CANCELLED
    assert r3.verdict == Verdict.UNKNOWN
    e_cancel.shutdown()

    # Case 4: Archive inspection disabled -> UNSUPPORTED, UNKNOWN, incomplete
    e_arc = _make_minimal_engine(tmp_path / "c4", [])
    z4 = tmp_path / "c4.zip"
    with zipfile.ZipFile(z4, "w") as zf:
        zf.writestr("ok.txt", "benign")
    r4 = e_arc.scan_file(z4, use_cache=False, scan_archives=False)
    assert r4.inspection_complete is False
    assert r4.status == FileOutcome.UNSUPPORTED
    assert r4.verdict == Verdict.UNKNOWN

    # Case 5: Corrupt ZIP -> ERROR, UNKNOWN, incomplete
    z5 = tmp_path / "c5_corrupt.zip"
    z5.write_bytes(b"PK\x03\x04corrupted_not_valid_zip_payload")
    r5 = e_arc.scan_file(z5, use_cache=False, scan_archives=True)
    assert r5.inspection_complete is False
    assert r5.status in (FileOutcome.ERROR, FileOutcome.UNSUPPORTED)
    assert r5.verdict == Verdict.UNKNOWN

    # Case 6: ZIP compression-ratio / expanded-size bomb -> PARTIAL/SKIPPED/SUSPICIOUS, incomplete
    z6 = tmp_path / "c6_bomb.zip"
    with zipfile.ZipFile(z6, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    req6 = ScanRequest(
        target=z6,
        use_cache=False,
        max_compression_ratio=2.0,
        max_archive_expanded_bytes=1024 * 1024,
        max_workers=1,
    )
    sr6 = e_arc.scan(req6)
    r6 = sr6.files[0]
    assert r6.inspection_complete is False
    assert r6.status != FileOutcome.CLEAN
    assert r6.verdict != Verdict.CLEAN
    e_arc.shutdown()

    # Case 7: TOCTOU mutation on disk mid-scan -> ERROR, UNKNOWN, incomplete
    e_mut = _make_minimal_engine(tmp_path / "c7", [_MutatingDetector()])
    f7 = tmp_path / "c7_mut.txt"
    f7.write_bytes(b"initial")
    r7 = e_mut.scan_file(f7, use_cache=False)
    assert r7.inspection_complete is False
    assert r7.file_identity_verified is False
    assert r7.status == FileOutcome.ERROR
    assert r7.verdict == Verdict.UNKNOWN
    e_mut.shutdown()

    # Case 8: In-memory scan_buffer detector crash -> ERROR, UNKNOWN, incomplete
    e_buf = _make_minimal_engine(tmp_path / "c8", [_CrashDetector()])
    rb = e_buf.scan_buffer(clean_bytes, filename="mem.txt")
    assert rb.inspection_complete is False
    assert rb.status == FileOutcome.ERROR
    assert rb.verdict == Verdict.UNKNOWN
    assert "failed" in rb.reason.lower()
    e_buf.shutdown()


# ---------------------------------------------------------------------------
# HTTP Service Hardening & Adversarial Fuzz Tests
# ---------------------------------------------------------------------------


def _raw_http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def test_http_service_hardening_auth_methods_bounds_and_schema(tmp_path: Path) -> None:
    engine = _make_minimal_engine(tmp_path, [], max_workers=2)
    sample = tmp_path / "target.txt"
    sample.write_text("clean content", encoding="utf-8")

    try:
        with SentinelLocalService(
            engine=engine,
            vault_dir=tmp_path / "vault",
            port=0,
            auth_token="audit-secret-token",
            max_queued_jobs=2,
        ) as svc:
            auth_headers = {
                "Authorization": "Bearer audit-secret-token",
                "Content-Type": "application/json",
            }

            # 1) Unauthenticated non-health requests rejected across GET, POST, PUT, DELETE
            for method, route in (
                ("GET", "/api/v1/status"),
                ("GET", "/api/v1/scans"),
                ("GET", "/api/v1/quarantine"),
                ("POST", "/api/v1/scans"),
                ("PUT", "/api/v1/status"),
                ("DELETE", "/api/v1/quarantine"),
                ("PATCH", "/api/v1/usb/scan"),
            ):
                st, _ = _raw_http_request(svc.host, svc.port, method, route)
                assert st == 401, f"{method} {route} returned {st} instead of 401"

            # Unauthenticated health remains 200
            st_h, _ = _raw_http_request(svc.host, svc.port, "GET", "/api/v1/health")
            assert st_h == 200

            # 2) Authenticated unsupported HTTP methods return 405
            for method in ("PUT", "DELETE", "PATCH"):
                st, _ = _raw_http_request(
                    svc.host, svc.port, method, "/api/v1/status", headers=auth_headers
                )
                assert st == 405

            # 3) Oversized Content-Length (>1MiB), invalid Content-Length, and Transfer-Encoding rejected
            st_big, _ = _raw_http_request(
                svc.host,
                svc.port,
                "POST",
                "/api/v1/scan/buffer",
                body=b"{}",
                headers={
                    "Authorization": "Bearer audit-secret-token",
                    "Content-Length": str(MAX_REQUEST_BODY_BYTES + 1),
                },
            )
            assert st_big == 413

            st_te, _ = _raw_http_request(
                svc.host,
                svc.port,
                "POST",
                "/api/v1/scan/buffer",
                body=b"2\r\n{}\r\n0\r\n\r\n",
                headers={
                    "Authorization": "Bearer audit-secret-token",
                    "Transfer-Encoding": "chunked",
                },
            )
            assert st_te == 411

            # 4) Strict schema validation rejects type/range/traversal fuzz payloads
            bad_scan_payloads = [
                {"target": str(sample), "max_workers": 9999},
                {"target": str(sample), "max_workers": 0},
                {"target": str(sample), "max_workers": True},
                {"target": str(sample), "use_cache": "yes"},
                {"target": str(sample) + "\x00evil"},
                {"target": 12345},
                [],
            ]
            for bad in bad_scan_payloads:
                st, _ = _raw_http_request(
                    svc.host,
                    svc.port,
                    "POST",
                    "/api/v1/scans",
                    body=json.dumps(bad).encode("utf-8"),
                    headers=auth_headers,
                )
                assert st == 400, f"Expected 400 for payload {bad!r}, got {st}"

            st_id, _ = _raw_http_request(
                svc.host,
                svc.port,
                "GET",
                "/api/v1/scans/..%2f..%2fetc",
                headers=auth_headers,
            )
            assert st_id == 400

            st_qid, _ = _raw_http_request(
                svc.host,
                svc.port,
                "POST",
                "/api/v1/quarantine/..evil/restore",
                body=b"{}",
                headers=auth_headers,
            )
            assert st_qid == 400

            st_tamper, _ = _raw_http_request(
                svc.host,
                svc.port,
                "POST",
                "/api/v1/security/tamper-lock",
                body=json.dumps({"action": "bypass_all"}).encode("utf-8"),
                headers=auth_headers,
            )
            assert st_tamper == 400

            st_buf, _ = _raw_http_request(
                svc.host,
                svc.port,
                "POST",
                "/api/v1/scan/buffer",
                body=json.dumps({"content": "hi", "yara_enabled": "nope"}).encode("utf-8"),
                headers=auth_headers,
            )
            assert st_buf == 400
    finally:
        engine.shutdown()


# ---------------------------------------------------------------------------
# Signed Updater Adversarial Tests
# ---------------------------------------------------------------------------


def _make_signed_manifest(
    *,
    version: str,
    private_key: Ed25519PrivateKey,
    key_id: str,
    entries: list[dict[str, Any]] | None = None,
    yara_rules: list[dict[str, Any]] | None = None,
    revoked_keys: list[str] | None = None,
    expires_delta: timedelta = timedelta(days=7),
) -> DefinitionManifest:
    now = datetime.now(timezone.utc)
    manifest = DefinitionManifest(
        version=version,
        created_at=now.isoformat(),
        expires_at=(now + expires_delta).isoformat(),
        payload_sha256="",
        entries=entries or [],
        yara_rules=yara_rules or [],
        revoked_keys=revoked_keys or [],
    )
    manifest.sign_ed25519(private_key, key_id=key_id)
    return manifest


def test_signed_updater_adversarial_rotation_rollback_revocation_and_interrupted_activation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.3.4")

    k1_priv = Ed25519PrivateKey.generate()
    k2_priv = Ed25519PrivateKey.generate()
    rogue_priv = Ed25519PrivateKey.generate()

    updater = DefinitionUpdater(
        store,
        trusted_keys={
            "key-v1": k1_priv.public_key(),
            "key-v2": k2_priv.public_key(),
        },
        backup_dir=tmp_path / "lkg",
    )

    valid_hash = hashlib.sha256(b"adversarial-updater-sample-v1").hexdigest()
    valid_entry = {
        "sha256": valid_hash,
        "category": "malware",
        "family": "AuditFamily",
        "source": "AuditTestFeed",
        "identifier": "Audit_Indicator_1",
        "version": "1.3.5",
        "review_status": "verified",
    }

    # 1) Untrusted key rejected cleanly without mutating DB
    m_rogue = _make_signed_manifest(version="1.3.5", private_key=rogue_priv, key_id="key-rogue", entries=[valid_entry])
    with pytest.raises(SignatureVerificationError):
        updater.apply_manifest(m_rogue)
    assert store.version == "1.3.4"

    # 2) Anti-rollback rejected cleanly (1.3.3 < 1.3.4)
    m_old = _make_signed_manifest(version="1.3.3", private_key=k1_priv, key_id="key-v1", entries=[valid_entry])
    with pytest.raises(RollbackProtectionError):
        updater.apply_manifest(m_old)
    assert store.version == "1.3.4"

    # 3) Expired manifest & payload digest tamper rejected
    m_expired = _make_signed_manifest(
        version="1.3.5",
        private_key=k1_priv,
        key_id="key-v1",
        expires_delta=timedelta(hours=-1),
    )
    with pytest.raises(ValidationError):
        updater.apply_manifest(m_expired)

    # 4) Self-revocation rejected (key-v1 trying to revoke itself)
    m_self_rev = _make_signed_manifest(
        version="1.3.5",
        private_key=k1_priv,
        key_id="key-v1",
        revoked_keys=["key-v1"],
    )
    with pytest.raises(SignatureVerificationError):
        updater.apply_manifest(m_self_rev)

    # 5) Invalid YARA rule rejected during pre-flight validation without corrupting active store
    m_bad_yara = _make_signed_manifest(
        version="1.3.5",
        private_key=k1_priv,
        key_id="key-v1",
        yara_rules=[{"rule_name": "BadSyntaxRule", "rule_content": "rule BadSyntaxRule { condition: $$$ }"}],
    )
    with pytest.raises((ValidationError, UpdateError)):
        updater.apply_manifest(m_bad_yara)
    assert store.version == "1.3.4"

    # 6) Duplicate YARA rule names in single manifest handled cleanly & key-v2 rotation + revoking key-v1 succeeds
    rule_body = 'rule Audit_Dup_Test { meta: source = "audit" rationale = "test" condition: uint16(0) == 0x5A4D }'
    m_rot = _make_signed_manifest(
        version="1.3.5",
        private_key=k2_priv,
        key_id="key-v2",
        entries=[valid_entry],
        yara_rules=[
            {"rule_name": "Audit_Dup_Test", "rule_content": rule_body},
            {"rule_name": "Audit_Dup_Test", "rule_content": rule_body},
        ],
        revoked_keys=["key-v1"],
    )
    res_rot = updater.apply_manifest(m_rot)
    assert res_rot.active_version == "1.3.5"
    assert updater.has_last_known_good() is True

    # Old revoked key-v1 is now permanently rejected even on newer version
    m_after_rev = _make_signed_manifest(version="1.3.6", private_key=k1_priv, key_id="key-v1")
    with pytest.raises(SignatureVerificationError):
        updater.apply_manifest(m_after_rev)

    # 7) Malformed manifest JSON & missing required fields rejected cleanly
    bad_json_path = tmp_path / "malformed_manifest.json"
    bad_json_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValidationError):
        updater.apply_manifest_file(bad_json_path)

    missing_field_path = tmp_path / "incomplete_manifest.json"
    missing_field_path.write_text(json.dumps({"version": "1.3.6"}), encoding="utf-8")
    with pytest.raises((ValidationError, KeyError, TypeError)):
        updater.apply_manifest_file(missing_field_path)

    # Payload tamper (payload_sha256 mismatch) rejected cleanly
    m_tampered = _make_signed_manifest(version="1.3.6", private_key=k2_priv, key_id="key-v2", entries=[valid_entry])
    m_tampered.entries.append(
        {
            "sha256": hashlib.sha256(b"tampered-extra").hexdigest(),
            "category": "malware",
            "family": "Tamper",
            "source": "Audit",
            "identifier": "Tamper_1",
            "version": "1.3.6",
            "review_status": "verified",
        }
    )
    with pytest.raises((SignatureVerificationError, ValidationError)):
        updater.apply_manifest(m_tampered)
    assert store.version == "1.3.5"

    # 8) Interrupted activation during active DB swap preserves 1.3.5 and leaves no leftover stage files; LKG recovers 1.3.4
    m_crash = _make_signed_manifest(version="1.3.6", private_key=k2_priv, key_id="key-v2")
    with monkeypatch.context() as mp:
        orig_replace = updater._replace_database

        def _crash_swap(src: Path, dst: Path) -> None:
            if dst == store.db_path:
                raise OSError("Simulated power loss during atomic DB replace")
            orig_replace(src, dst)

        mp.setattr(updater, "_replace_database", _crash_swap)
        with pytest.raises(UpdateError):
            updater.apply_manifest(m_crash)
    assert store.version == "1.3.5"
    assert list(tmp_path.glob("sentinel_stage_*")) == []
    # Corrupt active DB bytes and verify LKG snapshot restores the intact 1.3.5 store
    store.db_path.write_bytes(b"corrupted-partial-sqlite")
    assert updater.restore_last_known_good() is True
    assert store.version == "1.3.5"
    assert store.lookup_sha256(valid_hash) is not None
