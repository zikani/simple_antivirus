"""Tests for detector v2 contract bounds, redacted diagnostics, quarantine inspection, admin policy locks, and license/security docs."""

from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from PyQt6.QtWidgets import QLabel

from sentinel.cli.main import EXIT_CLEAN, main as cli_main
from sentinel.core.database import Database
from sentinel.core.logger import ActivityLogger
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.settings import SettingsStore
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.diagnostics import redact_path_string, redact_text, redact_value
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    DetectionEvidence,
    DetectorCapability,
    EvidenceStrength,
    FileOutcome,
)
from sentinel.engine.scanning.cache import ScanCache
from sentinel.service import SentinelLocalService
from sentinel.ui.pages.quarantine_page import QuarantinePage
from sentinel.ui.pages.settings_page import SettingsPage


def _make_engine(tmp_path: Path) -> SentinelEngine:
    store = DefinitionStore(
        tmp_path / "defs.db",
        json_seed_path=Path(__file__).resolve().parents[2] / "data" / "signatures.json",
    )
    return SentinelEngine(definition_store=store, cache=ScanCache(tmp_path / "cache.db"))


def test_detector_contract_v2_timeout_clamp_and_evidence_cap(tmp_path: Path) -> None:
    class _BoundedCustomDetector(BaseDetector):
        detector_id = "sentinel.test.bounded"
        name = "bounded_custom"
        version = "2.1.0"
        api_version = "2.0.0"
        trust_level = "verified_plugin"
        max_timeout_seconds = 0.05
        max_evidence_count = 2
        capabilities = (DetectorCapability.CUSTOM.value,)

        def inspect(self, context: FileContext) -> list[DetectionEvidence]:
            if context.path.name == "slow.bin":
                time.sleep(0.25)
                return []
            return [
                DetectionEvidence(
                    engine="bounded_custom",
                    engine_version="2.1.0",
                    identifier=f"ID-{idx}",
                    category="heuristic",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=f"Signal {idx}",
                )
                for idx in range(10)
            ]

    fast_file = tmp_path / "fast.bin"
    fast_file.write_bytes(b"hello world")
    slow_file = tmp_path / "slow.bin"
    slow_file.write_bytes(b"slow sample")

    engine = _make_engine(tmp_path)
    try:
        engine.register_detector(_BoundedCustomDetector())
        health_map = {h.detector_id: h for h in engine.get_detector_health()}
        bounded_h = health_map["sentinel.test.bounded"]
        assert bounded_h.api_version == "2.0.0"
        assert bounded_h.trust_level == "verified_plugin"

        fast_res = engine.scan_file(fast_file, use_cache=False)
        bounded_hits = [e for e in fast_res.evidence if e.engine == "bounded_custom"]
        assert len(bounded_hits) == 2

        # Even if caller gives a huge timeout, detector max_timeout_seconds=0.05s clamps it cleanly
        slow_res = engine.scan_file(slow_file, use_cache=False, detector_timeout_seconds=10.0)
        assert slow_res.status == FileOutcome.ERROR
        assert any("0.05s" in err for err in slow_res.detector_errors)
    finally:
        engine.shutdown()


def test_redacted_support_diagnostics_engine_cli_and_rest(tmp_path: Path, capsys) -> None:
    assert "/home/<REDACTED>/notes.txt" in redact_path_string("/home/alice/notes.txt")
    assert "C:\\Users\\<REDACTED>\\Desktop\\a.exe" in redact_path_string(r"C:\Users\Alice\Desktop\a.exe")
    red_txt = redact_text(
        "Authorization: Bearer supersecret_token_value\n-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----"
    )
    assert "supersecret_token_value" not in red_txt
    assert "<REDACTED_TOKEN>" in red_txt
    assert "<REDACTED_PEM_BLOCK>" in red_txt

    scrubbed = redact_value(
        {
            "auth_token": "tok-12345",
            "passphrase": "my-password",
            "raw_bytes": "top-secret-file-body",
            "user_path": "/home/bob/private/report.docx",
        }
    )
    assert scrubbed["auth_token"] == "<REDACTED_SECRET>"
    assert scrubbed["passphrase"] == "<REDACTED_SECRET>"
    assert scrubbed["raw_bytes"] == "<REDACTED_CONTENT>"
    assert "<REDACTED>" in scrubbed["user_path"]

    defs_db = tmp_path / "defs.db"
    cache_db = tmp_path / "cache.db"
    vault_dir = tmp_path / "vault"
    out_file = tmp_path / "diag.json"

    engine = SentinelEngine(
        definition_store=DefinitionStore(
            defs_db,
            json_seed_path=Path(__file__).resolve().parents[2] / "data" / "signatures.json",
        ),
        cache=ScanCache(cache_db),
    )
    try:
        bundle = engine.get_support_diagnostics(
            settings_snapshot={
                "definition_public_key_path": "/home/alice/keys/pub.pem",
                "auth_token": "should-never-leak",
            },
            redact=True,
        )
        assert bundle["redacted"] is True
        assert "alice" not in json.dumps(bundle).lower()
        assert "should-never-leak" not in json.dumps(bundle)
        assert bundle["capabilities"]["summary"]["total"] >= 1
    finally:
        engine.shutdown()

    # CLI diagnostics output file + JSON mode
    rc = cli_main(
        [
            "diagnostics",
            "--definitions-db",
            str(defs_db),
            "--cache-db",
            str(cache_db),
            "--output",
            str(out_file),
            "--json",
        ]
    )
    assert rc == EXIT_CLEAN
    written_meta = json.loads(capsys.readouterr().out)
    assert Path(written_meta["output_path"]).is_file()
    disk_bundle = json.loads(out_file.read_text(encoding="utf-8"))
    assert disk_bundle["schema_version"] == "1.1.0"

    # REST GET /api/v1/diagnostics
    engine2 = _make_engine(tmp_path)
    try:
        with SentinelLocalService(
            engine=engine2,
            vault_dir=vault_dir,
            port=0,
            auth_token="diag-test-token",
        ) as svc:
            req = urllib.request.Request(
                f"http://{svc.host}:{svc.port}/api/v1/diagnostics?timeline_limit=10",
                headers={"Authorization": "Bearer diag-test-token"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                assert resp.status == 200
                data = json.loads(resp.read().decode("utf-8"))
            assert data["redacted"] is True
            assert "capabilities" in data
            assert "protection_health" in data
            assert data["quarantine"]["count"] == 0
    finally:
        engine2.shutdown()


def test_settings_admin_policy_locks_and_ui_categories(tmp_path: Path, monkeypatch, qapp) -> None:
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    policy_file = tmp_path / "admin_policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "policy_version": "1.0",
                "administrator": "Acme SecOps",
                "locked_settings": {
                    "auto_quarantine": True,
                    "heuristic_sensitivity": "high",
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SENTINEL_ADMIN_POLICY_PATH", str(policy_file))

    store = SettingsStore()
    assert store.is_locked("auto_quarantine") is True
    assert store.auto_quarantine is True
    store.auto_quarantine = False  # Must fail closed / ignore local override
    assert store.auto_quarantine is True
    assert store.heuristic_sensitivity == "high"
    store.heuristic_sensitivity = "low"
    assert store.heuristic_sensitivity == "high"

    # Import cannot bypass locked settings
    import_cfg = tmp_path / "user_import.json"
    import_cfg.write_text(json.dumps({"auto_quarantine": False, "max_file_size_mb": 250}), encoding="utf-8")
    store.import_from(import_cfg)
    assert store.auto_quarantine is True
    assert store.max_file_size_mb == 250

    assert qapp is not None
    db = Database()
    page = None
    q_page = None
    try:
        logger = ActivityLogger(db)
        q_mgr = QuarantineManager(db)
        fake_mw = SimpleNamespace(
            settings=store,
            db=db,
            logger=logger,
            quarantine=q_mgr,
            pages={},
            update_quarantine_badge=lambda: None,
        )
        page = SettingsPage(fake_mw)
        label_texts = {lbl.text() for lbl in page.findChildren(QLabel)}
        for required_section in (
            "Protection",
            "Scanning",
            "Threat Intelligence",
            "Quarantine",
            "Exclusions",
            "Notifications",
            "Privacy",
            "Advanced",
            "Diagnostics",
            "About",
        ):
            assert required_section in label_texts
        assert not page.admin_policy_banner.isHidden()
        assert page.toggles["auto_quarantine"].isEnabled() is False
        assert page.sensitivity_combo.isEnabled() is False

        # QuarantinePage inspection + enriched 7-column layout
        sample = tmp_path / "malware_sample.bin"
        sample.write_bytes(b"test malicious bytes for quarantine inspection")
        q_rec = q_mgr.quarantine(sample, "KnownThreat", "Verified SHA-256")
        assert q_rec is not None
        insp = q_mgr.get_record_inspection(q_rec.id)
        assert insp["restore_eligible"] is True
        assert len(str(insp["sha256"])) == 64
        assert "Verified" in str(insp["integrity_status"])

        q_page = QuarantinePage(fake_mw)
        assert q_page.table.columnCount() == 7
        assert q_page.table.rowCount() == 1
        assert "Eligible" in q_page.table.item(0, 4).text()
    finally:
        if page is not None:
            page.close()
            page.deleteLater()
        if q_page is not None:
            q_page.close()
            q_page.deleteLater()
        qapp.processEvents()
        db._conn.close()


def test_root_license_and_security_policy_files_exist() -> None:
    root = Path(__file__).resolve().parents[2]
    lic = root / "LICENSE"
    sec = root / "SECURITY.md"
    assert lic.is_file()
    assert sec.is_file()
    assert "GNU GENERAL PUBLIC LICENSE" in lic.read_text(encoding="utf-8")
    assert "Vulnerability" in sec.read_text(encoding="utf-8")
