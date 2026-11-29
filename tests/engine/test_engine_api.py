"""Headless engine API tests, ceiling checks, and benign false-positive corpus regression suite."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from sentinel.core.constants import EICAR_STRING
from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import (
    MAX_ARCHIVE_DEPTH_CEILING,
    MAX_FILE_SIZE_MB_CEILING,
    MAX_WORKERS_CEILING,
)
from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    ScanRequest,
    Verdict,
)
from sentinel.engine.scanning.cache import ScanCache


class _DummyCustomDetector(BaseDetector):
    name = "custom_test_detector"
    version = "0.1.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if context.path.name == "trigger_custom.bin":
            return [
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="CUSTOM-MATCH",
                    category="verified_hash",
                    strength=EvidenceStrength.STRONG,
                    description="Custom pluggable detector match",
                    file_hash=context.sha256,
                )
            ]
        return []


def test_engine_imports_and_scans_without_pyqt6(tmp_path: Path):
    """Sentinel Core must import and scan in a clean Python process with zero PyQt6 loaded."""
    sample = tmp_path / "eicar.txt"
    sample.write_bytes(EICAR_STRING)
    db_path = tmp_path / "defs.db"
    cache_path = tmp_path / "cache.db"

    script = f"""
import sys
from pathlib import Path
from sentinel.engine.api import SentinelEngine, ScanRequest
from sentinel.engine.scanning.cache import ScanCache

assert "PyQt6" not in sys.modules
assert "sentinel.ui" not in sys.modules

engine = SentinelEngine.default(
    definitions_db_path=Path({str(db_path)!r}),
    cache=ScanCache(Path({str(cache_path)!r})),
)
result = engine.scan(ScanRequest(target=Path({str(sample)!r})))
assert "PyQt6" not in sys.modules
assert "sentinel.ui" not in sys.modules
assert result.summary.test_artifact == 1
assert result.files[0].verdict.value == "test_artifact"
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"


def test_request_enforces_hard_safety_ceilings(tmp_path: Path):
    req = ScanRequest(
        target=tmp_path,
        max_file_size_mb=999999,
        max_workers=256,
        max_archive_depth=99,
        scan_large_files=True,
    )
    assert req.max_file_size_mb == MAX_FILE_SIZE_MB_CEILING
    assert req.max_workers == MAX_WORKERS_CEILING
    assert req.max_archive_depth == MAX_ARCHIVE_DEPTH_CEILING


def test_pluggable_detector_registration_without_modifying_orchestrator(tmp_path: Path):
    target = tmp_path / "trigger_custom.bin"
    target.write_bytes(b"custom-payload")

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    engine.register_detector(_DummyCustomDetector())

    res = engine.scan_file(target, use_cache=False)
    assert res.status == FileOutcome.MALICIOUS
    assert any(e.engine == "custom_test_detector" for e in res.evidence)

    assert engine.remove_detector("custom_test_detector") is True
    res_after = engine.scan_file(target, use_cache=False)
    assert res_after.status == FileOutcome.CLEAN


def test_benign_corpus_zero_false_positives(tmp_path: Path):
    """Verify empty files, trivial strings, docs with crypto terms, and misleading names are NOT malicious."""
    (tmp_path / "empty.bin").write_bytes(b"")
    (tmp_path / "single_a.txt").write_bytes(b"a")
    (tmp_path / "trivial_digits.txt").write_bytes(b"123456")
    (tmp_path / "trivial_test.txt").write_bytes(b"test")
    (tmp_path / "crypto_policy_notes.txt").write_text(
        "We encrypt backups, decrypt logs for audit, accept bitcoin or card payment."
    )
    (tmp_path / "svchost.exe").write_text("harmless placeholder text named svchost.exe")
    dl = tmp_path / "Downloads"
    dl.mkdir()
    (dl / "legit_setup.exe").write_bytes(b"MZ" + b"\x00" * 150)

    store = DefinitionStore(
        tmp_path / "defs.db",
        json_seed_path=Path(__file__).resolve().parents[2] / "data" / "signatures.json",
    )
    engine = SentinelEngine(definition_store=store, cache=ScanCache(tmp_path / "cache.db"))

    result = engine.scan(ScanRequest(target=tmp_path, max_workers=2))
    assert result.summary.malicious == 0
    assert result.summary.suspicious == 0
    assert result.summary.test_artifact == 0
    assert result.summary.clean == 7
    assert all(f.verdict == Verdict.CLEAN for f in result.files)
