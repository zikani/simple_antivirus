"""Regression tests for quarantine crash/tamper UX, read-through SignatureDatabase, pipeline split, and CLI JSON envelope."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sentinel.cli.main import (
    CLI_JSON_SCHEMA_VERSION,
    CLI_SCHEMA_ID,
    EXIT_CLEAN,
    main as cli_main,
)
from sentinel.core.database import Database
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.signature_db import SignatureDatabase
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.response.quarantine import (
    QuarantineError,
    RecoverableQuarantineService,
)


def test_quarantine_tamper_crash_recovery_and_page_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtWidgets import QApplication

    from sentinel.ui.pages.quarantine_page import QuarantinePage

    vault_dir = tmp_path / "vault"
    svc = RecoverableQuarantineService(vault_dir)

    # 1) Create valid isolated item and simulate interrupted temp file left on disk
    sample_ok = tmp_path / "ok.bin"
    sample_ok.write_bytes(b"safe-test-payload-1")
    entry_ok = svc.isolate(sample_ok, verdict="suspicious", reason="audit test ok")
    orphan_tmp = vault_dir / "payloads" / "interrupted.tmp"
    orphan_tmp.parent.mkdir(parents=True, exist_ok=True)
    orphan_tmp.write_bytes(b"partial-crash-write")

    active = svc.list_entries(active_only=True)
    assert any(e.entry_id == entry_ok.entry_id for e in active)
    assert svc.verify_entry_integrity(entry_ok.entry_id) is True

    # 2) Create second item and tamper with its encrypted payload blob
    sample_bad = tmp_path / "bad.bin"
    sample_bad.write_bytes(b"safe-test-payload-2")
    entry_bad = svc.isolate(sample_bad, verdict="malicious", reason="audit test tamper")
    payload_path = Path(entry_bad.storage_path)
    raw = bytearray(payload_path.read_bytes())
    raw[-1] ^= 0xFF
    payload_path.write_bytes(bytes(raw))

    assert svc.verify_entry_integrity(entry_bad.entry_id) is False
    with pytest.raises(QuarantineError):
        svc.restore(entry_bad.entry_id)

    # 3) Wire QuarantineManager + QuarantinePage and run live integrity audit
    monkeypatch.setattr("sentinel.core.database.database_path", lambda: tmp_path / "q.db")
    monkeypatch.setattr("sentinel.core.quarantine.quarantine_dir", lambda: vault_dir)
    db = Database()
    qm = QuarantineManager(db)
    audit = qm.verify_all_integrity()
    assert audit["total"] == 2
    assert audit["verified"] == 1
    assert audit["corrupted"] == 1

    _app = QApplication.instance() or QApplication([])
    main_win = MagicMock()
    main_win.db = db
    main_win.quarantine = qm
    main_win.logger = MagicMock()
    main_win.pages = {}

    page = QuarantinePage(main_win)
    ui_audit = page._verify_all_integrity(show_dialog=False)
    assert ui_audit["verified"] == 1
    assert ui_audit["corrupted"] == 1
    assert "1 verified" in page.integrity_summary_lbl.text()
    assert "1 corrupt" in page.integrity_summary_lbl.text()


def test_quarantine_metadata_hmac_tamper_blocks_restore(tmp_path: Path) -> None:
    import sqlite3

    vault_dir = tmp_path / "vault_hmac"
    svc = RecoverableQuarantineService(vault_dir)
    sample = tmp_path / "meta_test.bin"
    sample.write_bytes(b"hello-hmac")
    entry = svc.isolate(sample, verdict="suspicious", reason="hmac test")

    idx_db = vault_dir / "quarantine_index.db"
    conn = sqlite3.connect(str(idx_db))
    try:
        conn.execute(
            "UPDATE quarantine_entries SET metadata_hmac = '' , reason = 'tampered' WHERE entry_id = ?",
            (entry.entry_id,),
        )
        conn.commit()
    finally:
        conn.close()

    svc2 = RecoverableQuarantineService(vault_dir)
    with pytest.raises(QuarantineError):
        svc2.restore(entry.entry_id)


def test_signature_database_read_through_definition_store(tmp_path: Path) -> None:
    store_path = tmp_path / "definitions.db"
    store = DefinitionStore(store_path)
    sha_a = "a" * 64
    sha_b = "b" * 64
    store.set_version("2.0.0")
    store.add_sha256_definition(
        {
            "sha256": sha_a,
            "category": "malware",
            "family": "TestFamA",
            "identifier": "ID-A",
            "source": "UnitTest",
            "version": "2.0.0",
        }
    )
    store.add_indicator("suspicious_extensions", ".evil")

    sig_db = SignatureDatabase(
        db_path=tmp_path / "legacy_sig.db",
        auto_seed=False,
        definition_store=store,
    )
    assert sig_db.is_read_through is True
    assert sig_db.source_of_truth == "definition_store"
    assert sig_db.version == "2.0.0"
    assert sig_db.hash_categories.get(sha_a) == "malware"
    assert ".evil" in sig_db.suspicious_extensions
    assert sig_db.get_summary()["source_of_truth"] == "definition_store"
    assert sig_db.get_summary()["known_hashes"] == 1

    # Update authoritative store without calling sync_with_definition_store()
    store.set_version("2.1.0")
    store.add_sha256_definition(
        {
            "sha256": sha_b,
            "category": "ransomware",
            "family": "TestFamB",
            "identifier": "ID-B",
            "source": "UnitTest",
            "version": "2.1.0",
        }
    )
    assert sig_db.version == "2.1.0"
    assert sig_db.hash_categories.get(sha_b) == "ransomware"
    assert sig_db.get_summary()["known_hashes"] == 2



def test_definition_store_empty_results_never_fall_back_to_stale_legacy_rows(
    tmp_path: Path,
) -> None:
    import sqlite3

    store = DefinitionStore(tmp_path / "authoritative.db")
    legacy_path = tmp_path / "legacy.db"
    sig_db = SignatureDatabase(
        db_path=legacy_path, auto_seed=False, definition_store=store
    )
    conn = sqlite3.connect(str(legacy_path))
    try:
        conn.execute(
            "INSERT INTO hash_blacklist (hash, category, added_at) VALUES (?, ?, ?)",
            ("c" * 64, "legacy", "2026-01-01"),
        )
        conn.execute(
            "INSERT INTO known_malware_hashes (hash, category, added_at) VALUES (?, ?, ?)",
            ("d" * 64, "legacy-malware", "2026-01-01"),
        )
        conn.execute("INSERT INTO suspicious_extensions (extension) VALUES (?)", (".old",))
        conn.execute("INSERT INTO double_extension_patterns (pattern) VALUES (?)", ("*.old.exe",))
        conn.execute("INSERT INTO heuristic_folders (folder_path) VALUES (?)", ("C:/legacy-malware",))
        conn.execute("INSERT INTO heuristic_extensions (extension) VALUES (?)", (".legacy",))
        conn.execute("INSERT INTO file_type_priorities (extension, priority) VALUES (?, ?)", (".legacy", "high"))
        conn.execute(
            "INSERT INTO behavioral_signatures (type, value, description) VALUES (?, ?, ?)",
            ("suspicious_process_names", "legacy.exe", "stale"),
        )
        conn.commit()
    finally:
        conn.close()

    assert sig_db.hash_blacklist == []
    assert sig_db.known_malware_hashes == {}
    assert sig_db.hash_categories == {}
    assert sig_db.suspicious_extensions == []
    assert sig_db.double_extension_patterns == []
    assert sig_db.heuristic_folders == []
    assert sig_db.heuristic_extensions == []
    assert sig_db.file_type_priorities == {"high": [], "medium": [], "low": []}
    assert sig_db.behavioral_signatures == {
        "suspicious_process_names": [],
        "suspicious_registry_keys": [],
        "suspicious_network_ports": [],
    }


def test_orchestrator_pipeline_split_exports_and_size() -> None:
    import sentinel.engine.orchestrator as orch
    import sentinel.engine.pipeline as pipe

    for name in (
        "DetectorQueueFullError",
        "DetectorExecutionRejectedError",
        "DetectorHungError",
        "_DaemonTimeoutExecutor",
        "_DetectorTelemetry",
        "_detector_applies",
        "get_global_stuck_worker_count",
    ):
        assert getattr(orch, name) is getattr(pipe, name)

    orch_lines = len(Path(orch.__file__).read_text(encoding="utf-8").splitlines())
    assert orch_lines < 1200


def test_cli_json_commands_include_versioned_envelope(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "benign.txt"
    target.write_text("just normal text", encoding="utf-8")
    defs_db = tmp_path / "defs.db"
    cache_db = tmp_path / "cache.db"

    rc_ver = cli_main(
        ["--definitions-db", str(defs_db), "--cache-db", str(cache_db), "version", "--json"]
    )
    assert rc_ver == EXIT_CLEAN
    ver_payload = json.loads(capsys.readouterr().out)
    assert ver_payload["cli_schema"] == CLI_SCHEMA_ID
    assert ver_payload["cli_schema_version"] == CLI_JSON_SCHEMA_VERSION
    assert ver_payload["cli_command"] == "version"
    assert "engine_version" in ver_payload

    rc_scan = cli_main(
        [
            "--definitions-db",
            str(defs_db),
            "--cache-db",
            str(cache_db),
            "scan",
            str(target),
            "--json",
        ]
    )
    assert rc_scan == EXIT_CLEAN
    scan_payload = json.loads(capsys.readouterr().out)
    assert scan_payload["cli_schema"] == CLI_SCHEMA_ID
    assert scan_payload["cli_schema_version"] == CLI_JSON_SCHEMA_VERSION
    assert scan_payload["cli_command"] == "scan"
    assert "summary" in scan_payload
