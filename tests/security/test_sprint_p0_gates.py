"""Adversarial & P0 regression tests for Sentinel 2.0 Next Sprint reliability gates."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from sentinel.cli.main import EXIT_INCOMPLETE, main as cli_main
from sentinel.core.database import Database
from sentinel.core.models import ScanReport, ScanType
from sentinel.core.quarantine import QuarantineManager
from sentinel.engine.config import EngineConfig
from sentinel.engine.errors import UpdateError
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater
from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    Verdict,
)
from sentinel.engine.response.quarantine import RecoverableQuarantineService
from sentinel.engine.verdict import VerdictPolicy
from sentinel.service.server import SentinelLocalService


def test_verdict_to_action_matrix_blocks_weak_and_incomplete_destructive_actions(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"benign")

    weak_only = DetectionEvidence(
        engine="heuristic",
        engine_version="1.0",
        identifier="ext_rule",
        category="suspicious_extension",
        strength=EvidenceStrength.WEAK_CONTEXT,
        description="Extension context only",
    )
    eicar_ev = DetectionEvidence(
        engine="hash",
        engine_version="1.0",
        identifier="EICAR",
        category="test_artifact",
        strength=EvidenceStrength.DEFINITIVE,
        description="EICAR test artifact",
    )
    moderate_ev = DetectionEvidence(
        engine="static_pe",
        engine_version="1.0",
        identifier="rwx_section",
        category="pe_anomaly",
        strength=EvidenceStrength.MODERATE,
        description="PE section RWX",
    )
    strong_ev = DetectionEvidence(
        engine="hash",
        engine_version="1.0",
        identifier="SHA256-BAD",
        category="ransomware",
        strength=EvidenceStrength.DEFINITIVE,
        description="Verified ransomware hash",
    )

    # Weak context alone resolves to CLEAN and denies destructive actions
    weak_decision = VerdictPolicy.evaluate([weak_only])
    assert weak_decision.verdict == Verdict.CLEAN
    assert weak_decision.reason_code == "weak_context_only"
    assert weak_decision.auto_quarantine_eligible is False

    # Synthetic MALICIOUS lacking strong evidence or identity verification MUST be refused
    tampered_mal = FileScanResult(
        path=sample,
        status=FileOutcome.MALICIOUS,
        verdict=Verdict.MALICIOUS,
        evidence=[weak_only],
        file_identity_verified=True,
        snapshot_consistent=True,
    )
    assert VerdictPolicy.is_auto_quarantine_allowed(tampered_mal) is False
    assert VerdictPolicy.is_action_allowed(tampered_mal, "delete")[0] is False

    unverified_id = FileScanResult(
        path=sample,
        status=FileOutcome.MALICIOUS,
        verdict=Verdict.MALICIOUS,
        evidence=[strong_ev],
        file_identity_verified=False,
        snapshot_consistent=True,
    )
    assert VerdictPolicy.is_auto_quarantine_allowed(unverified_id) is False
    assert VerdictPolicy.is_action_allowed(unverified_id, "quarantine")[0] is False

    # EICAR & moderate suspicious never trigger automatic quarantine or delete
    for status, verdict, evs in (
        (FileOutcome.TEST_ARTIFACT, Verdict.TEST_ARTIFACT, [eicar_ev]),
        (FileOutcome.SUSPICIOUS, Verdict.SUSPICIOUS, [moderate_ev]),
        (FileOutcome.ERROR, Verdict.UNKNOWN, [strong_ev]),
        (FileOutcome.INACCESSIBLE, Verdict.UNKNOWN, []),
        (FileOutcome.CANCELLED, Verdict.UNKNOWN, []),
        (FileOutcome.SKIPPED, Verdict.UNKNOWN, []),
        (FileOutcome.UNSUPPORTED, Verdict.UNKNOWN, []),
    ):
        res = FileScanResult(
            path=sample,
            status=status,
            verdict=verdict,
            evidence=evs,
            file_identity_verified=True,
            snapshot_consistent=True,
        )
        assert VerdictPolicy.is_auto_quarantine_allowed(res) is False
        assert VerdictPolicy.is_action_allowed(res, "block")[0] is False
        assert VerdictPolicy.is_action_allowed(res, "delete")[0] is False

    # Verified strong/definitive malicious result permits auto-quarantine and confirmed delete
    verified_mal = FileScanResult(
        path=sample,
        status=FileOutcome.MALICIOUS,
        verdict=Verdict.MALICIOUS,
        evidence=[strong_ev],
        file_identity_verified=True,
        snapshot_consistent=True,
    )
    assert VerdictPolicy.is_auto_quarantine_allowed(verified_mal) is True
    assert VerdictPolicy.is_action_allowed(verified_mal, "delete")[0] is True
    explanation = VerdictPolicy.explain(verified_mal)
    assert explanation["policy_version"] == VerdictPolicy.version
    assert explanation["actions"]["auto_quarantine"]["allowed"] is True
    assert explanation["evidence_provenance"][0]["engine"] == "hash"


def test_incomplete_error_cancelled_outcomes_propagate_through_ui_cli_and_rest(
    tmp_path: Path, main_window, scans_page, status_page, capsys
) -> None:
    # 1) UI ScanReport propagation: partial/cancelled must NEVER show clean/Active
    now = datetime.now()
    partial_report = ScanReport(
        scan_type=ScanType.CUSTOM,
        files_checked=4,
        threats_found=0,
        duration_seconds=0.5,
        started_at=now,
        finished_at=now,
        inspection_complete=False,
        completeness="partial",
        cancelled=False,
        incomplete_files=2,
        skipped_files=2,
    )
    scans_page._on_scan_finished(partial_report)
    assert "incomplete" in scans_page.progress_title.text().lower()

    status_page._on_scan_finished(partial_report)
    assert status_page.ring.status_lbl.text() == "Incomplete"

    cancelled_report = ScanReport(
        scan_type=ScanType.QUICK,
        files_checked=1,
        threats_found=0,
        duration_seconds=0.2,
        started_at=now,
        finished_at=now,
        inspection_complete=False,
        completeness="cancelled",
        cancelled=True,
    )
    scans_page._on_scan_finished(cancelled_report)
    assert "cancelled" in scans_page.progress_title.text().lower()
    status_page._on_scan_finished(cancelled_report)
    assert status_page.ring.status_lbl.text() == "Cancelled"

    # Restore UI status for subsequent tests
    status_page._update_protection_state()

    # 2) CLI + REST incomplete outcome propagation (oversized file skipped -> incomplete != clean)
    big = tmp_path / "oversized.bin"
    big.write_bytes(b"A" * (2 * 1024 * 1024))
    from sentinel.engine.api import SentinelEngine
    from sentinel.engine.models import ScanRequest

    eng = SentinelEngine(
        config=EngineConfig(),
        definition_store=DefinitionStore(tmp_path / "defs.db"),
    )
    try:
        res = eng.scan(ScanRequest(target=big, max_file_size_mb=1, use_cache=False))
        assert res.summary.skipped == 1
        assert res.summary.inspection_complete is False
        assert res.summary.completeness == InspectionCompleteness.PARTIAL
    finally:
        eng.shutdown()

    # Directory containing broken symlink (or oversized skipped file on unprivileged Windows) exits with EXIT_INCOMPLETE
    scan_dir = tmp_path / "scan_target"
    scan_dir.mkdir()
    broken = scan_dir / "dangling.txt"
    try:
        broken.symlink_to(tmp_path / "does_not_exist.txt")
        rc = cli_main(["scan", str(scan_dir), "--json"])
    except OSError:
        big_dir_file = scan_dir / "oversized.bin"
        big_dir_file.write_bytes(b"B" * (2 * 1024 * 1024))
        rc = cli_main(["scan", str(scan_dir), "--json", "--max-size-mb", "1"])
    assert rc == EXIT_INCOMPLETE
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["summary"]["inspection_complete"] is False

    # REST job exposes top-level inspection_complete=False when incomplete
    oversized_fallback = (scan_dir / "oversized.bin").exists()
    svc_engine = (
        SentinelEngine(
            config=EngineConfig(max_file_size_mb=1),
            definition_store=DefinitionStore(tmp_path / "defs_svc.db"),
        )
        if oversized_fallback
        else None
    )
    svc = SentinelLocalService(
        engine=svc_engine, vault_dir=tmp_path / "vault", host="127.0.0.1", port=0
    )
    svc.start()
    try:
        job = svc.jobs.submit(target=scan_dir)
        # Wait briefly for job worker
        import time

        for _ in range(50):
            cur = svc.jobs.get(job.scan_id)
            if cur and cur.status.value in ("completed", "cancelled", "failed"):
                break
            time.sleep(0.05)
        payload = svc.jobs.get(job.scan_id).to_dict()
        assert payload["inspection_complete"] is False
        assert payload["completeness"] in ("partial", "failed")
    finally:
        svc.stop()
        if svc_engine is not None:
            svc_engine.shutdown()


def test_authoritative_quarantine_reconciliation_and_restore_eligibility(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr("sentinel.core.quarantine.quarantine_dir", lambda: tmp_path / "vault")
    monkeypatch.setattr("sentinel.core.database.database_path", lambda: tmp_path / "sentinel.db")
    db = Database()
    try:
        qm = QuarantineManager(db)
        mal = tmp_path / "cli_isolated.exe"
        mal.write_bytes(b"bad-binary-payload")

        # Isolate directly through the authoritative service (simulating CLI/REST or interrupted DB sync)
        auth_svc = RecoverableQuarantineService(tmp_path / "vault")
        entry = auth_svc.isolate(mal, verdict="malicious", reason="CLI isolation")
        assert qm.get_count() == 1
        recs = qm.get_all_records()
        assert len(recs) == 1
        assert recs[0].filename == "cli_isolated.exe"

        eligible, reason = qm.is_restore_eligible(recs[0].id)
        assert eligible is True, reason

        # Corrupt ciphertext -> restore eligibility fails closed with clear message
        Path(entry.storage_path).write_bytes(b"CORRUPT_BLOB")
        eligible_bad, reason_bad = qm.is_restore_eligible(recs[0].id)
        assert eligible_bad is False
        assert "envelope" in reason_bad.lower() or "integrity" in reason_bad.lower()

        # Authority deletes entry -> projection automatically cleans up
        auth_svc.delete(entry.entry_id, confirmed=True)
        assert qm.get_count() == 0
    finally:
        db._conn.close()


def test_interrupted_update_cleanup_and_corrupt_lkg_rejection(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    backup_dir = tmp_path / "defs_lkg"
    backup_dir.mkdir(parents=True, exist_ok=True)
    stale_stage = tmp_path / "sentinel_stage_abandoned.db"
    stale_stage.write_text("partial-crash", encoding="utf-8")
    stale_tmp = backup_dir / "definitions-lkg-abandoned.tmp"
    stale_tmp.write_text("partial-crash", encoding="utf-8")

    updater = DefinitionUpdater(store, backup_dir=backup_dir)
    assert not stale_stage.exists()
    assert not stale_tmp.exists()

    # Corrupt LKG file must fail closed on restore_last_known_good()
    updater.lkg_path.write_bytes(b"not a valid sqlite database")
    with pytest.raises(UpdateError):
        updater.restore_last_known_good()


def test_local_api_adversarial_validation_and_confirmed_delete(tmp_path: Path) -> None:
    svc = SentinelLocalService(vault_dir=tmp_path / "vault", host="127.0.0.1", port=0)
    svc.start()
    try:
        headers = {
            "Authorization": f"Bearer {svc.auth_token}",
            "Content-Type": "application/json",
        }
        base = f"http://127.0.0.1:{svc.port}"

        # 1) Non-existent / broken symlink target rejected cleanly on POST /api/v1/scans
        dangling = tmp_path / "dangling.bin"
        try:
            dangling.symlink_to(tmp_path / "missing.bin")
            bad_scan_target = dangling
        except OSError:
            bad_scan_target = tmp_path / "missing.bin"
        req = Request(
            f"{base}/api/v1/scans",
            data=json.dumps({"target": str(bad_scan_target)}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with pytest.raises(HTTPError) as exc:
            urlopen(req, timeout=5)
        assert exc.value.code == 400

        # 2) Symlink (or missing) pubkey_file rejected cleanly on POST /api/v1/definitions/update
        real_key = tmp_path / "real.pem"
        real_key.write_text("not-a-key", encoding="utf-8")
        sym_key = tmp_path / "sym.pem"
        try:
            sym_key.symlink_to(real_key)
            bad_key_target = sym_key
        except OSError:
            bad_key_target = tmp_path / "missing_key.pem"
        req_upd = Request(
            f"{base}/api/v1/definitions/update",
            data=json.dumps({"file": str(tmp_path / "m.json"), "pubkey_file": str(bad_key_target)}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with pytest.raises(HTTPError) as exc2:
            urlopen(req_upd, timeout=5)
        assert exc2.value.code == 400

        # 3) Invalid USB mount_path rejected on POST /api/v1/usb/scan
        req_usb = Request(
            f"{base}/api/v1/usb/scan",
            data=json.dumps({"mount_path": str(tmp_path / "nonexistent_usb")}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with pytest.raises(HTTPError) as exc3:
            urlopen(req_usb, timeout=5)
        assert exc3.value.code == 400

        # 4) Confirmed quarantine delete requires confirmed=true
        sample = tmp_path / "qsample.exe"
        sample.write_bytes(b"qdata")
        auth_svc = RecoverableQuarantineService(tmp_path / "vault")
        entry = auth_svc.isolate(sample, verdict="malicious", reason="test")

        req_del_unconf = Request(
            f"{base}/api/v1/quarantine/{entry.entry_id}/delete",
            data=json.dumps({"confirmed": False}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with pytest.raises(HTTPError) as exc4:
            urlopen(req_del_unconf, timeout=5)
        assert exc4.value.code == 400

        req_del_ok = Request(
            f"{base}/api/v1/quarantine/{entry.entry_id}/delete",
            data=json.dumps({"confirmed": True}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urlopen(req_del_ok, timeout=5) as resp:
            deleted_payload = json.loads(resp.read().decode("utf-8"))
        assert deleted_payload["deleted"] is True
    finally:
        svc.stop()
