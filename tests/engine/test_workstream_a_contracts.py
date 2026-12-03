"""Workstream A validation tests: detector contracts, bounded timeouts, health telemetry, and concurrency."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    DetectorCapability,
    DetectorHealthState,
    EvidenceStrength,
    FileOutcome,
    InspectionCompleteness,
    ScanRequest,
    ScanStage,
    Verdict,
)
from sentinel.engine.scanning.cache import ScanCache


def _make_engine(tmp_path: Path) -> SentinelEngine:
    store = DefinitionStore(
        tmp_path / "defs.db",
        json_seed_path=Path(__file__).resolve().parents[2] / "data" / "signatures.json",
    )
    return SentinelEngine(definition_store=store, cache=ScanCache(tmp_path / "cache.db"))


def test_builtin_detectors_declare_ids_capabilities_and_attribution(tmp_path: Path):
    sample = tmp_path / "hello.txt"
    sample.write_text("benign plain text")

    engine = _make_engine(tmp_path)
    try:
        health_list = engine.get_detector_health()
        assert len(health_list) >= 8
        ids = {h.detector_id for h in health_list}
        assert {
            "sentinel.detector.hash",
            "sentinel.detector.yara",
            "sentinel.detector.indicator",
            "sentinel.detector.heuristic",
            "sentinel.detector.pe_static",
            "sentinel.detector.elf_static",
            "sentinel.detector.document_static",
            "sentinel.detector.script_static",
        }.issubset(ids)
        assert all(h.state == DetectorHealthState.READY for h in health_list)
        assert all(len(h.capabilities) >= 1 for h in health_list)

        res = engine.scan_file(sample, use_cache=False)
        assert res.status == FileOutcome.CLEAN
        assert res.verdict == Verdict.CLEAN
        assert res.inspection_complete is True
        assert res.definition_digest
        assert res.yara_digest
        assert ScanStage.DETECTOR_INSPECTION.value in res.stages_completed
        assert ScanStage.IDENTITY_REVALIDATION.value in res.stages_completed
        assert ScanStage.VERDICT_EVALUATION.value in res.stages_completed
        assert "sentinel.detector.hash" in res.detector_ids
        assert "sentinel.detector.yara" in res.detector_versions

        after_health = {h.detector_id: h for h in engine.get_detector_health()}
        assert after_health["sentinel.detector.hash"].calls == 1
        assert after_health["sentinel.detector.hash"].avg_latency_ms >= 0.0
    finally:
        engine.shutdown()


def test_detector_timeout_never_claims_clean_and_records_telemetry(tmp_path: Path):
    class _SlowDetector(BaseDetector):
        detector_id = "sentinel.test.slow"
        name = "slow_detector"
        version = "0.1.0"
        capabilities = (DetectorCapability.CUSTOM.value,)

        def inspect(self, context: FileContext) -> list[DetectionEvidence]:
            time.sleep(0.35)
            return []

    sample = tmp_path / "target.txt"
    sample.write_text("harmless content")

    engine = _make_engine(tmp_path)
    try:
        engine.register_detector(_SlowDetector())
        res = engine.scan_file(sample, use_cache=True, detector_timeout_seconds=0.05)

        assert res.status == FileOutcome.ERROR
        assert res.verdict == Verdict.UNKNOWN
        assert res.inspection_complete is False
        assert res.completeness == InspectionCompleteness.FAILED
        assert any("slow_detector: timeout" in err for err in res.detector_errors)
        assert any("slow_detector: timeout" in r for r in res.incomplete_reasons)
        # Never cached when a detector times out
        assert engine.cache.count() == 0

        health = {h.detector_id: h for h in engine.get_detector_health()}
        slow_h = health["sentinel.test.slow"]
        assert slow_h.timeouts == 1
        assert slow_h.errors == 1
        assert slow_h.state == DetectorHealthState.DEGRADED
    finally:
        engine.shutdown()


def test_failed_detector_init_prevents_silent_clean(tmp_path: Path):
    class _BrokenInitDetector(BaseDetector):
        detector_id = "sentinel.test.broken_init"
        name = "broken_init_detector"
        version = "0.1.0"

        def initialize(self) -> None:
            raise RuntimeError("missing native model")

        def inspect(self, context: FileContext) -> list[DetectionEvidence]:
            return []

    sample = tmp_path / "doc.txt"
    sample.write_text("clean content")
    engine = _make_engine(tmp_path)
    try:
        engine.register_detector(_BrokenInitDetector())
        health = {h.detector_id: h for h in engine.get_detector_health()}
        assert health["sentinel.test.broken_init"].state == DetectorHealthState.FAILED

        res = engine.scan_file(sample, use_cache=False)
        assert res.status == FileOutcome.ERROR
        assert res.verdict == Verdict.UNKNOWN
        assert res.inspection_complete is False
    finally:
        engine.shutdown()


def test_cancellation_mid_detector_loop_cannot_produce_clean(tmp_path: Path):
    token = CancellationToken()

    class _CancellingDetector(BaseDetector):
        detector_id = "sentinel.test.canceller"
        name = "canceller_detector"
        version = "1.0.0"

        def inspect(self, context: FileContext) -> list[DetectionEvidence]:
            token.cancel()
            return []

    sample = tmp_path / "cancel_me.txt"
    sample.write_text("data")
    engine = _make_engine(tmp_path)
    try:
        engine.register_detector(_CancellingDetector())
        res = engine.scan(ScanRequest(target=sample, max_workers=1, cancellation_token=token))
        assert len(res.files) == 1
        assert res.files[0].status == FileOutcome.CANCELLED
        assert res.files[0].verdict == Verdict.UNKNOWN
        assert res.files[0].inspection_complete is False
        assert res.summary.inspection_complete is False
    finally:
        engine.shutdown()


def test_concurrent_detector_register_remove_and_reload_during_active_scan(tmp_path: Path):
    for i in range(40):
        (tmp_path / f"sample_{i}.txt").write_text(f"payload {i}")

    class _EphemeralDetector(BaseDetector):
        detector_id = "sentinel.test.ephemeral"
        name = "ephemeral_detector"
        version = "1.0.0"
        cleaned_up = False

        def inspect(self, context: FileContext) -> list[DetectionEvidence]:
            time.sleep(0.002)
            return []

        def cleanup(self) -> None:
            self.cleaned_up = True

    engine = _make_engine(tmp_path)
    mutator_errors: list[BaseException] = []
    scan_results = []

    def _run_scan() -> None:
        scan_results.append(engine.scan(ScanRequest(target=tmp_path, max_workers=4, use_cache=False)))

    def _mutate_detectors() -> None:
        try:
            for _ in range(10):
                det = _EphemeralDetector()
                engine.register_detector(det)
                engine.reload_definitions()
                engine.remove_detector("ephemeral_detector")
                assert det.cleaned_up is True
        except BaseException as exc:  # pragma: no cover
            mutator_errors.append(exc)

    try:
        t1 = threading.Thread(target=_run_scan)
        t2 = threading.Thread(target=_mutate_detectors)
        t1.start()
        t2.start()
        t1.join(timeout=20)
        t2.join(timeout=20)
        assert not mutator_errors
        assert len(scan_results) == 1
        res = scan_results[0]
        assert res.summary.total_seen >= 40
        assert res.summary.error == 0
    finally:
        engine.shutdown()
