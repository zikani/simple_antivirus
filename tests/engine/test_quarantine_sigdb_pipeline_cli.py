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



def test_quarantine_restore_audit_failure_rolls_back_without_losing_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sentinel.engine.response.quarantine import QuarantineState

    vault = tmp_path / "restore_rollback_vault"
    source = tmp_path / "restore_me.bin"
    source.write_bytes(b"important-user-file")
    service = RecoverableQuarantineService(vault)
    entry = service.isolate(source, verdict="malicious", reason="rollback test")
    storage = Path(entry.storage_path)

    def fail_audit(**_kwargs: object) -> None:
        raise OSError("simulated audit storage failure")

    monkeypatch.setattr(service.audit, "record", fail_audit)
    with pytest.raises(QuarantineError):
        service.restore(entry.entry_id)

    assert not source.exists()
    assert storage.is_file()
    restored = service.get_entry(entry.entry_id)
    assert restored is not None
    assert restored.state == QuarantineState.VERIFIED
    assert service.verify_entry_integrity(entry.entry_id)


def test_quarantine_overwrite_restore_audit_failure_preserves_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = tmp_path / "overwrite_rollback_vault"
    source = tmp_path / "existing.bin"
    source.write_bytes(b"original-user-content")
    service = RecoverableQuarantineService(vault)
    entry = service.isolate(source, verdict="malicious", reason="overwrite rollback")
    source.write_bytes(b"newer-user-content")

    def fail_audit(**_kwargs: object) -> None:
        raise OSError("simulated audit storage failure")

    monkeypatch.setattr(service.audit, "record", fail_audit)
    with pytest.raises(QuarantineError):
        service.restore(entry.entry_id, overwrite=True)

    assert source.read_bytes() == b"newer-user-content"
    assert Path(entry.storage_path).is_file()


def test_detector_executor_shutdown_and_hung_worker_recovery() -> None:
    import threading
    import time

    from sentinel.engine.pipeline.executor import (
        DetectorHungError,
        _DaemonTimeoutExecutor,
    )

    executor = _DaemonTimeoutExecutor(max_workers=2, max_queue_size=4)
    started = threading.Event()
    release = threading.Event()
    outcome: list[BaseException] = []

    def blocked() -> str:
        started.set()
        release.wait(2.0)
        return "recovered"

    def invoke() -> None:
        try:
            executor.run(blocked, timeout=0.05, detector_id="hung-test")
        except BaseException as exc:
            outcome.append(exc)

    caller = threading.Thread(target=invoke)
    caller.start()
    assert started.wait(1.0)
    caller.join(1.0)
    assert outcome and isinstance(outcome[0], TimeoutError)
    with pytest.raises(DetectorHungError):
        executor.run(lambda: "must-not-run", timeout=0.2, detector_id="hung-test")

    release.set()
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline and executor.telemetry()["hung_detector_ids"]:
        time.sleep(0.01)
    assert executor.telemetry()["hung_detector_ids"] == []
    shutdown = executor.shutdown(join_timeout=1.0)
    assert shutdown["closed"] is True
    with pytest.raises(RuntimeError):
        executor.run(lambda: None, timeout=0.1)


def test_pipeline_routing_covers_pe_elf_documents_and_scripts() -> None:
    from types import SimpleNamespace

    from sentinel.engine.models import DetectorCapability
    from sentinel.engine.pipeline.routing import _detector_applies

    cases = (
        (DetectorCapability.STATIC_PE.value, "sample.exe", b"MZ", "pe_executable"),
        (DetectorCapability.STATIC_ELF.value, "sample", b"\\x7fELF", "elf_binary"),
        (DetectorCapability.STATIC_DOCUMENT.value, "sample.pdf", b"%PDF-", "pdf_document"),
        (DetectorCapability.STATIC_SCRIPT.value, "sample.ps1", b"Write-Output", "script"),
    )
    for capability, filename, header, file_type in cases:
        detector = SimpleNamespace(capabilities=(capability,))
        context = SimpleNamespace(
            path=Path(filename), header=header, file_type=file_type
        )
        assert _detector_applies(detector, context), filename

    # Specialized detectors must not be routed to unrelated known formats.
    detector = SimpleNamespace(capabilities=(DetectorCapability.STATIC_PE.value,))
    context = SimpleNamespace(
        path=Path("sample.pdf"), header=b"%PDF-", file_type="pdf_document"
    )
    assert not _detector_applies(detector, context)




def test_signature_database_mutations_write_to_authoritative_store(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "mutation_definitions.db")
    sig_db = SignatureDatabase(
        db_path=tmp_path / "mutation_legacy.db",
        auto_seed=False,
        definition_store=store,
    )

    blacklist_hash = "e" * 64
    malware_hash = "f" * 64
    sig_db.add_hash(blacklist_hash)
    sig_db.add_known_malware_hash(malware_hash, "ransomware")
    sig_db.add_suspicious_extension(".sentinel-test")
    sig_db.add_double_extension_pattern("*.sentinel-test.exe")
    sig_db.add_heuristic_folder("C:/sentinel-test")
    sig_db.add_heuristic_extension(".sentinel-script")
    sig_db.set_file_type_priority(".sentinel-test", "high")
    sig_db.add_behavioral_signature("suspicious_process_names", "sentinel-test.exe")

    assert blacklist_hash in sig_db.hash_blacklist
    assert sig_db.hash_categories[malware_hash] == "ransomware"
    assert ".sentinel-test" in sig_db.suspicious_extensions
    assert "*.sentinel-test.exe" in sig_db.double_extension_patterns
    assert "C:/sentinel-test" in sig_db.heuristic_folders
    assert ".sentinel-script" in sig_db.heuristic_extensions
    assert ".sentinel-test" in sig_db.file_type_priorities["high"]
    assert "sentinel-test.exe" in sig_db.behavioral_signatures["suspicious_process_names"]

    sig_db.set_file_type_priority(".sentinel-test", "low")
    assert ".sentinel-test" not in sig_db.file_type_priorities["high"]
    assert ".sentinel-test" in sig_db.file_type_priorities["low"]

    sig_db.remove_hash(blacklist_hash)
    assert blacklist_hash not in sig_db.hash_categories
    assert blacklist_hash not in sig_db.hash_blacklist



def test_pipeline_scan_performance_smoke_reports_latency_and_throughput(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import json
    import time

    from sentinel.engine.config import EngineConfig
    from sentinel.engine.detection.base import BaseDetector, FileContext
    from sentinel.engine.models import ScanRequest
    from sentinel.engine.orchestrator import ScanOrchestrator
    from sentinel.engine.scanning.cache import ScanCache

    class BenchmarkDetector(BaseDetector):
        detector_id = "sentinel.test.pipeline_benchmark"
        name = "pipeline-benchmark"
        version = "1.0"

        def inspect(self, context: FileContext) -> list:
            # Exercise the extracted executor path without expensive detection work.
            return []

    corpus = tmp_path / "perf_corpus"
    corpus.mkdir()
    for index in range(32):
        (corpus / f"sample_{index:03d}.txt").write_bytes(
            (f"benign sentinel pipeline benchmark payload {index}\n" * 8).encode()
        )

    definitions = DefinitionStore(tmp_path / "perf_definitions.db")
    cache = ScanCache(tmp_path / "perf_cache.db")
    orchestrator = ScanOrchestrator(
        config=EngineConfig(),
        definition_store=definitions,
        detectors=[BenchmarkDetector()],
        cache=cache,
    )
    try:
        started = time.perf_counter()
        result = orchestrator.scan(
            ScanRequest(
                target=corpus,
                max_workers=2,
                io_workers=2,
                batch_size=8,
                queue_maxsize=16,
                use_cache=False,
                scan_archives=False,
            )
        )
        elapsed = max(time.perf_counter() - started, 1e-9)
        latencies = sorted(item.duration_ms for item in result.files)
        p50 = latencies[len(latencies) // 2] if latencies else 0.0
        p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))] if latencies else 0.0
        metrics = {
            "files": len(result.files),
            "elapsed_seconds": round(elapsed, 6),
            "files_per_second": round(len(result.files) / elapsed, 2),
            "file_latency_p50_ms": round(p50, 3),
            "file_latency_p95_ms": round(p95, 3),
            "pipeline_workers": 2,
            "detectors": 1,
        }
        with capsys.disabled():
            print("SENTINEL_PIPELINE_PERF " + json.dumps(metrics, sort_keys=True))
        assert len(result.files) == 32
        assert all(item.inspection_complete for item in result.files)
        assert metrics["files_per_second"] > 0
    finally:
        orchestrator._timeout_executor.shutdown(join_timeout=1.0)

