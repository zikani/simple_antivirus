"""Phase 3 §20.2 & §20.5 tests: live update atomicity, audit backpressure, quarantine key-loss, and ransomware behavior model."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel.engine.api import SentinelEngine
from sentinel.engine.behavioral.models import FileActivityEvent
from sentinel.engine.behavioral.ransomware_detector import RansomwareBehaviorDetector
from sentinel.engine.errors import (
    QuarantineIntegrityError,
    RollbackProtectionError,
    SignatureVerificationError,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.updater import DefinitionUpdater
from sentinel.engine.models import FileOutcome, ScanRequest
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import QuarantineState, RecoverableQuarantineService
from sentinel.engine.response.recovery import reconcile_incomplete
from sentinel.engine.scanning.cache import ScanCache


def _signed_manifest(
    private_key: Ed25519PrivateKey,
    *,
    version: str,
    key_id: str = "k1",
    sha256_entries: list[str] | None = None,
    revoked_keys: list[str] | None = None,
) -> DefinitionManifest:
    now = datetime.now(timezone.utc)
    entries = [
        {
            "sha256": digest,
            "name": f"QA.Test.{digest[:8]}",
            "family": "TestFamily",
            "severity": "malicious",
            "source": "qa_phase3",
            "confidence": "high",
            "review_status": "verified",
            "validation_tier": "locally_curated",
        }
        for digest in (sha256_entries or [])
    ]
    manifest = DefinitionManifest(
        version=version,
        created_at=now.isoformat(),
        expires_at=(now + timedelta(days=7)).isoformat(),
        payload_sha256="",
        entries=entries,
        yara_rules=[],
        revoked_keys=list(revoked_keys or []),
    )
    return manifest.sign_ed25519(private_key, key_id=key_id)


def test_definition_update_atomicity_under_concurrent_scans(tmp_path: Path) -> None:
    priv1 = Ed25519PrivateKey.generate()
    pub1 = priv1.public_key()
    priv2 = Ed25519PrivateKey.generate()
    pub2 = priv2.public_key()

    defs_path = tmp_path / "defs.db"
    store = DefinitionStore(defs_path)
    store.set_version("1.0.0")
    cache_path = tmp_path / "scan_cache.db"
    engine = SentinelEngine(definition_store=store, cache=ScanCache(cache_path))

    sample = tmp_path / "later_flagged.bin"
    payload = b"phase3-atomic-update-sample-bytes-001"
    sample.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    # Warm scan cache as CLEAN before signature update
    before = engine.scan_file(sample, use_cache=True)
    assert before.status == FileOutcome.CLEAN

    updater = DefinitionUpdater(
        store,
        trusted_keys={"k1": pub1, "k2": pub2},
    )

    stop_event = threading.Event()
    errors: list[Exception] = []
    scan_count = 0
    count_lock = threading.Lock()

    def _scan_worker() -> None:
        nonlocal scan_count
        while not stop_event.is_set():
            try:
                res = engine.scan_file(sample, use_cache=True)
                assert res.status in (FileOutcome.CLEAN, FileOutcome.MALICIOUS)
                with count_lock:
                    scan_count += 1
            except Exception as exc:
                errors.append(exc)
                return

    threads = [threading.Thread(target=_scan_worker) for _ in range(3)]
    for t in threads:
        t.start()

    try:
        # Apply signed update introducing `digest` while concurrent scans run
        m2 = _signed_manifest(priv1, version="1.1.0", key_id="k1", sha256_entries=[digest])
        res2 = updater.apply_manifest(m2)
        assert res2.success is True
        assert res2.active_version == "1.1.0"

        # Rotate signing key to k2 and revoke k1
        m3 = _signed_manifest(priv2, version="1.2.0", key_id="k2", revoked_keys=["k1"])
        res3 = updater.apply_manifest(m3)
        assert res3.success is True
        assert res3.active_version == "1.2.0"

        # Revoked key k1 must now be rejected
        m_revoked = _signed_manifest(priv1, version="1.3.0", key_id="k1")
        with pytest.raises(SignatureVerificationError):
            updater.apply_manifest(m_revoked)

        # Downgrade to 1.0.5 must be rejected
        m_old = _signed_manifest(priv2, version="1.0.5", key_id="k2")
        with pytest.raises(RollbackProtectionError):
            updater.apply_manifest(m_old)

        # Let workers execute a few iterations against updated store
        time.sleep(0.05)
    finally:
        stop_event.set()
        for t in threads:
            t.join(timeout=5.0)

    assert not errors, f"Concurrent scan errors during live update: {errors}"
    assert scan_count > 0

    # After live update, previously cached CLEAN file MUST now be detected as MALICIOUS
    after = engine.scan_file(sample, use_cache=True)
    assert after.status == FileOutcome.MALICIOUS

    # Interrupted staging file cleanup & LKG restore work cleanly
    leftover = defs_path.parent / "sentinel_stage_orphaned.db"
    leftover.write_bytes(b"partial")
    assert updater.reconcile_interrupted_updates() >= 1
    assert not leftover.exists()
    assert updater.has_last_known_good() is True
    assert updater.restore_last_known_good() is True


def test_audit_backpressure_and_hash_chain_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = ResponseAuditLog(db_path)

    for i in range(4):
        assert audit.record_best_effort(
            action="quarantine",
            entry_id=f"e-{i}",
            original_path=f"/tmp/file_{i}.bin",
            sha256="a" * 64,
            state="verified",
            success=True,
            details="ok",
        )
    h_ok = audit.health(verify_chain=True)
    assert h_ok["healthy"] is True
    assert h_ok["chain_valid"] is True
    assert h_ok["dropped_records"] == 0

    # Tamper directly with row 2 -> health reports unhealthy chain break
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE response_audit_log SET details = 'tampered' WHERE id = 2")
        conn.commit()
    finally:
        conn.close()
    h_tampered = audit.health(verify_chain=True)
    assert h_tampered["healthy"] is False
    assert h_tampered["chain_valid"] is False

    # Backpressure / write failure does not raise in record_best_effort() and reports dropped_records
    audit.db_path = tmp_path / "nonexistent_dir_does_not_exist" / "blocked.db"
    assert audit.record_best_effort(
        action="quarantine",
        entry_id="e-drop",
        original_path="/tmp/x",
        sha256="b" * 64,
        state="failed",
        success=False,
    ) is False
    h_drop = audit.health()
    assert h_drop["healthy"] is False
    assert h_drop["dropped_records"] == 1
    assert h_drop["write_errors"] == 1


def test_quarantine_key_loss_and_unverified_restore_fail_closed(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    svc = RecoverableQuarantineService(vault, encrypt=True)
    sample = tmp_path / "secret_threat.bin"
    sample.write_bytes(b"payload-for-key-loss-test")

    entry = svc.isolate(sample, verdict="malicious", reason="Phase 3 key-loss check")
    assert entry.state == QuarantineState.VERIFIED

    # Simulate interrupted restore where destination file has WRONG bytes -> must NOT mark RESTORED
    sample.write_bytes(b"corrupted-wrong-bytes")
    svc._set_state(entry.entry_id, QuarantineState.RESTORE_PENDING)
    report = reconcile_incomplete(svc)
    assert report.finalized_restored == 0
    assert svc.get_entry(entry.entry_id).state == QuarantineState.VERIFIED
    sample.unlink()

    # Simulate master key loss (delete/replace vault key) -> restore MUST fail closed
    key_files = [p for p in vault.iterdir() if p.is_file() and "key" in p.name.lower()]
    if key_files:
        for kf in key_files:
            kf.write_bytes(b"\x00" * 32)
        fresh_svc = RecoverableQuarantineService(vault, encrypt=True)
        with pytest.raises(QuarantineIntegrityError):
            fresh_svc.restore(entry.entry_id)


def test_ransomware_behavior_model_benign_vs_malicious_non_destructive(tmp_path: Path) -> None:
    canary = tmp_path / ".sentinel_canary.docx"
    det = RansomwareBehaviorDetector(
        window_seconds=10.0,
        mass_modify_threshold=15,
        entropy_burst_threshold=8,
        high_entropy_cutoff=7.2,
        alert_cooldown_seconds=10.0,
        canary_paths=[canary],
    )

    # Benign corpus: normal editing/compiling with moderate entropy and normal extensions -> zero alerts
    t0 = 1000.0
    benign_alerts = []
    for i in range(10):
        benign_alerts.extend(
            det.record_activity(
                FileActivityEvent(
                    path=str(tmp_path / f"src_{i}.py"),
                    operation="modified",
                    pid=500,
                    process_name="python3",
                    entropy=4.6,
                    timestamp=t0 + i * 0.2,
                )
            )
        )
    assert benign_alerts == []

    # Canary tripwire emits explainable CRITICAL alert
    canary_alerts = det.record_activity(
        FileActivityEvent(
            path=str(canary),
            operation="modified",
            pid=999,
            process_name="suspicious_locker",
            entropy=7.9,
            timestamp=t0 + 20.0,
        )
    )
    assert any(a.rule_id == "RANSOM_CANARY_TRIPWIRE" and a.mitre_technique == "T1486" for a in canary_alerts)

    # Extension rename burst emits explainable alert
    ext_alerts = []
    for i in range(5):
        ext_alerts.extend(
            det.record_activity(
                FileActivityEvent(
                    path=str(tmp_path / f"doc_{i}.pdf"),
                    dest_path=str(tmp_path / f"doc_{i}.pdf.locked"),
                    operation="renamed",
                    pid=999,
                    process_name="suspicious_locker",
                    timestamp=t0 + 21.0 + i * 0.1,
                )
            )
        )
    assert any(a.rule_id == "RANSOM_EXTENSION_MUTATION_BURST" for a in ext_alerts)
    assert canary.exists() is False  # Detector never creates/deletes user files itself
