"""Headless integration tests for K0-K4 Windows event correlation -> SentinelEngine pipeline."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.integrations.windows_events import EventAction, WindowsEventCorrelator
from sentinel.engine.integrations.windows_service import (
    EventFlag,
    MockDriverEventSource,
    PolicyMode,
    PolicySnapshot,
    StatusCode,
    TimeoutFallback,
    WindowsServiceBridge,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import DetectionEvidence, EvidenceStrength, FileOutcome, Verdict
from sentinel.engine.scanning.cache import ScanCache

EICAR_BYTES = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


class _SlowDetector(BaseDetector):
    name = "slow_test_detector"
    version = "1.0.0"

    def __init__(self, delay_seconds: float) -> None:
        self.delay_seconds = delay_seconds

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        time.sleep(self.delay_seconds)
        return []


def _build_isolated_engine(tmp_path: Path) -> SentinelEngine:
    db_path = tmp_path / "defs.db"
    cache = ScanCache(tmp_path / "scan_cache.db")
    store = DefinitionStore(db_path)
    return SentinelEngine(definition_store=store, cache=cache)


def test_integrations_package_has_zero_pyqt6_or_ui_imports() -> None:
    code = (
        "import sys; "
        "import sentinel.engine.integrations; "
        "assert 'PyQt6' not in sys.modules; "
        "assert 'sentinel.ui' not in sys.modules; "
        "assert 'sentinel.core' not in sys.modules"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_mock_event_pipeline_clean_eicar_and_known_malicious_audit_vs_enforce(tmp_path: Path) -> None:
    engine = _build_isolated_engine(tmp_path)
    malware_payload = b"sentinel-controlled-malicious-sample-bytes"
    malware_sha = hashlib.sha256(malware_payload).hexdigest()
    engine.definition_store.add_sha256_definition(
        {
            "sha256": malware_sha,
            "category": "trojan",
            "family": "Test.Win32.ControlledSample",
            "source": "unit-test",
            "identifier": "TEST-CONTROLLED-001",
            "version": "2026.11.29",
            "review_status": "verified",
        }
    )

    clean_file = tmp_path / "notes.txt"
    clean_file.write_text("benign developer notes\n", encoding="utf-8")

    eicar_file = tmp_path / "eicar.com"
    eicar_file.write_bytes(EICAR_BYTES)

    mal_file = tmp_path / "dropper.bin"
    mal_file.write_bytes(malware_payload)

    bridge = WindowsServiceBridge(queue_capacity=64)
    bridge.start()
    audit_policy = PolicySnapshot(
        policy_version=2,
        mode=PolicyMode.AUDIT_ONLY,
        decision_deadline_ms=100,
    ).signed()
    assert bridge.apply_policy(audit_policy) == StatusCode.OK

    source = MockDriverEventSource()
    correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=0.0)
    try:
        for path in (clean_file, eicar_file, mal_file):
            msg = source.build_file_event(path, flags=int(EventFlag.MODIFIED))
            assert bridge.submit_message(msg) == StatusCode.OK

        records = correlator.drain_all()
        assert len(records) == 3

        assert records[0].outcome == FileOutcome.CLEAN
        assert records[0].policy_action == EventAction.ALLOW

        assert records[1].outcome == FileOutcome.TEST_ARTIFACT
        assert records[1].verdict == Verdict.TEST_ARTIFACT
        assert records[1].policy_action == EventAction.ALLOW

        # In AUDIT_ONLY mode, known malicious file is logged as audit_would_block, not denied
        assert records[2].outcome == FileOutcome.MALICIOUS
        assert records[2].policy_action == EventAction.AUDIT_LOG
        assert correlator.get_metrics().audit_would_block == 1

        # Upgrade policy to CONTROLLED_ENFORCE and re-evaluate known malicious file
        enforce_policy = PolicySnapshot(
            policy_version=3,
            mode=PolicyMode.CONTROLLED_ENFORCE,
            decision_deadline_ms=100,
        ).signed()
        assert bridge.apply_policy(enforce_policy) == StatusCode.OK
        assert (
            bridge.submit_message(source.build_file_event(mal_file, flags=int(EventFlag.EXECUTE_INTENT)))
            == StatusCode.OK
        )
        enforced = correlator.drain_all()
        assert len(enforced) == 1
        assert enforced[0].verdict == Verdict.MALICIOUS
        assert enforced[0].policy_action == EventAction.DENY
        assert correlator.get_metrics().enforced_denies == 1
    finally:
        correlator.close()


def test_event_coalescing_toctou_replacement_and_reparse_handling(tmp_path: Path) -> None:
    engine = _build_isolated_engine(tmp_path)
    target = tmp_path / "mutable.bin"
    target.write_bytes(b"initial clean bytes")

    bridge = WindowsServiceBridge(queue_capacity=64)
    bridge.start()
    source = MockDriverEventSource()
    correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=2.0)

    try:
        ev1 = source.build_file_event(target, correlation_id="rename-seq-1")
        ev2 = source.build_file_event(target, correlation_id="rename-seq-1")
        bridge.submit_message(ev1)
        bridge.submit_message(ev2)

        first_batch = correlator.drain_all()
        assert len(first_batch) == 2
        assert first_batch[0].outcome == FileOutcome.CLEAN
        # Second identical event inside window is coalesced cleanly
        assert first_batch[1].outcome == FileOutcome.SKIPPED
        assert correlator.get_metrics().deduplicated_events == 1

        # Simulate TOCTOU: file is captured while clean, then mutated on disk before scan
        stale_ev = source.build_file_event(target, correlation_id="toctou-1")
        target.write_bytes(EICAR_BYTES)
        os.utime(target, ns=(time.time_ns() + 1_000_000, time.time_ns() + 1_000_000))

        bridge.submit_message(stale_ev)
        toctou_batch = correlator.drain_all()
        assert len(toctou_batch) == 1
        assert toctou_batch[0].identity_changed is True
        assert toctou_batch[0].outcome == FileOutcome.TEST_ARTIFACT
        assert correlator.get_metrics().toctou_replacements >= 1

        # Missing / vanished file reports INACCESSIBLE (never CLEAN)
        ghost = tmp_path / "deleted.bin"
        ghost_ev = source.build_file_event(ghost)
        bridge.submit_message(ghost_ev)
        ghost_batch = correlator.drain_all()
        assert ghost_batch[0].outcome == FileOutcome.INACCESSIBLE

        # Reparse/symlink event is safely skipped without traversal
        reparse_ev = source.build_file_event(target, is_reparse_point=True)
        bridge.submit_message(reparse_ev)
        reparse_batch = correlator.drain_all()
        assert reparse_batch[0].outcome == FileOutcome.SKIPPED
    finally:
        correlator.close()


def test_deadline_timeout_fallback_and_queue_overload_visibility(tmp_path: Path) -> None:
    engine = _build_isolated_engine(tmp_path)
    engine.register_detector(_SlowDetector(delay_seconds=0.25))

    sample = tmp_path / "slow.bin"
    sample.write_bytes(b"timeout test bytes")

    bridge = WindowsServiceBridge(queue_capacity=3)
    bridge.start()
    policy = PolicySnapshot(
        policy_version=2,
        mode=PolicyMode.CONTROLLED_ENFORCE,
        decision_deadline_ms=50,
        timeout_fallback=TimeoutFallback.AUDIT_AND_QUEUE,
    ).signed()
    assert bridge.apply_policy(policy) == StatusCode.OK

    source = MockDriverEventSource()
    correlator = WindowsEventCorrelator(
        bridge,
        engine,
        queue_maxsize=2,
        coalesce_window_seconds=0.0,
        scan_timeout_seconds=0.02,
    )
    try:
        # Exceed local correlator queue bound (maxsize=2)
        for _ in range(3):
            assert bridge.submit_message(source.build_file_event(sample)) == StatusCode.OK

        records = correlator.drain_all()
        assert len(records) == 2
        assert correlator.get_metrics().dropped_events == 1
        assert records[0].timed_out is True
        assert records[0].status_code == StatusCode.TIMEOUT_FALLBACK
        assert records[0].policy_action == EventAction.AUDIT_LOG
        assert bridge.get_health().timeout_fallbacks == 2
    finally:
        correlator.close()


def test_live_native_c_service_to_python_engine_ipc_transport(tmp_path: Path) -> None:
    import shutil
    import socket
    import struct
    import pytest

    if sys.platform == "win32":
        pytest.skip("POSIX AF_UNIX C service daemon test runs on POSIX hosts")
    gcc = shutil.which("gcc")
    if gcc is None or not hasattr(socket, "AF_UNIX"):
        pytest.skip("Requires gcc and AF_UNIX support")

    from sentinel.engine.integrations.windows_service import (
        BinaryProtocolCodec,
        UnixDomainServiceTransport,
    )

    root = Path(__file__).resolve().parents[2]
    svc_exe = tmp_path / "SentinelService"
    subprocess.run(
        [
            gcc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            f"-I{root / 'native/sentinel_service/include'}",
            str(root / "native/sentinel_service/src/protocol_validator.c"),
            str(root / "native/sentinel_service/src/service_core.c"),
            str(root / "native/sentinel_service/src/win_service_main.c"),
            "-o",
            str(svc_exe),
        ],
        check=True,
    )

    clean_file = tmp_path / "clean.txt"
    clean_file.write_text("benign file\n", encoding="utf-8")
    eicar_file = tmp_path / "eicar.com"
    eicar_file.write_bytes(EICAR_BYTES)

    ipc_sock = tmp_path / "ipc.sock"
    drv_sock = tmp_path / "drv.sock"

    proc = subprocess.Popen(
        [str(svc_exe), "--ipc-socket", str(ipc_sock), "--driver-socket", str(drv_sock)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        assert ready_line.startswith("READY "), f"Unexpected service output: {ready_line}"

        # 1. Simulate kernel driver writing raw binary SentinelDriverRecordWire packets (valid + malformed)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as dsock:
            dsock.connect(str(drv_sock))
            for path_obj in (clean_file, eicar_file):
                st = os.lstat(path_obj)
                rec = BinaryProtocolCodec.pack_driver_record(
                    str(path_obj),
                    file_size_bytes=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                )
                dsock.sendall(rec)
                status_wire = struct.unpack("<I", dsock.recv(4))[0]
                assert status_wire == 0  # SENTINEL_STATUS_OK

            # Corrupt driver version byte and verify C service rejects before queuing
            bad_rec = bytearray(
                BinaryProtocolCodec.pack_driver_record(str(clean_file), file_size_bytes=12)
            )
            bad_rec[4] = 99  # protocol_version = 99
            dsock.sendall(bytes(bad_rec))
            bad_status_wire = struct.unpack("<I", dsock.recv(4))[0]
            assert bad_status_wire == 3  # SENTINEL_STATUS_INVALID_VERSION

        # 2. Connect Python SentinelEngine bridge to the live C service over OS IPC
        transport = UnixDomainServiceTransport(ipc_sock)
        bridge = WindowsServiceBridge(transport=transport)
        bridge.start()

        audit_policy = PolicySnapshot(
            policy_version=2,
            mode=PolicyMode.AUDIT_ONLY,
            decision_deadline_ms=100,
        ).signed()
        assert bridge.apply_policy(audit_policy) == StatusCode.OK

        health = bridge.get_health()
        assert health.service_running is True
        assert health.queue_depth == 2
        assert health.rejected_messages == 1
        assert health.policy_mode == PolicyMode.AUDIT_ONLY

        engine = _build_isolated_engine(tmp_path)
        correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=0.0)
        try:
            records = correlator.drain_all()
            assert len(records) == 2
            assert records[0].outcome == FileOutcome.CLEAN
            assert records[1].outcome == FileOutcome.TEST_ARTIFACT
        finally:
            correlator.close()
            bridge.stop()
    finally:
        proc.terminate()
        proc.wait(timeout=5)
