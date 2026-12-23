"""Tests for native component lifecycle management and engine↔parity-manager wiring."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.windows_events import (
    WindowsDefenderParityManager,
    WindowsEventCorrelator,
)
from sentinel.engine.integrations.windows_service import (
    BinaryProtocolCodec,
    MessageType,
    NativeComponentError,
    NativeComponentManager,
    NativeServiceTransport,
    ProtocolValidator,
    StatusCode,
    WindowsServiceBridge,
)


@pytest.fixture(autouse=True)
def _simulate_windows_for_native_component_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise the injected sc.exe/fltmc.exe runner on non-Windows CI hosts."""
    monkeypatch.setattr(NativeComponentManager, "is_supported", staticmethod(lambda: True))


_SC_RUNNING = """\
SERVICE_NAME: SentinelService
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
        SERVICE_EXIT_CODE  : 0  (0x0)
        CHECKPOINT         : 0x0
        WAIT_HINT          : 0x0
        PID                : 4321
        FLAGS              :
"""

_SC_MISSING = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n"

_FLTMC_FILTERS = """\
Filter Name                     Num Instances    Altitude    Frame
------------------------------  -------------  ------------  -----
sentinel_minifilter             3              328010       0
WdFilter                        5              328010       0
"""


def _fake_runner(calls: list[list[str]]):
    def _run(args: list[str]) -> tuple[int, str, str]:
        calls.append(list(args))
        joined = " ".join(args)
        if joined.startswith("sc.exe query"):
            return 0, _SC_RUNNING, ""
        if joined.startswith("sc.exe create") or joined.startswith("sc.exe description"):
            return 0, "", ""
        if joined.startswith("sc.exe start"):
            return 0, _SC_RUNNING, ""
        if joined.startswith("sc.exe stop"):
            return 0, "", ""
        if joined.startswith("sc.exe delete"):
            return 0, "", ""
        if joined.startswith("fltmc.exe filters"):
            return 0, _FLTMC_FILTERS, ""
        if joined.startswith("fltmc.exe instances"):
            return 0, "VolumeName\n----------\nC:\\\nD:\\\n", ""
        if joined.startswith("fltmc.exe load"):
            return 0, "", ""
        if joined.startswith("fltmc.exe unload"):
            return 0, "", ""
        return 1, "", f"unexpected args: {args}"

    return _run


def test_native_component_manager_query_status_parses_scm_and_fltmc() -> None:
    calls: list[list[str]] = []
    mgr = NativeComponentManager(runner=_fake_runner(calls))
    status = mgr.query_status()

    assert status.service_installed is True
    assert status.service_state == "RUNNING"
    assert status.service_pid == 4321
    assert status.driver_loaded is True
    assert status.driver_instances == ("C:\\", "D:\\")
    assert any("sc.exe query" in " ".join(c) for c in calls)
    assert any("fltmc.exe filters" in " ".join(c) for c in calls)


def test_native_component_manager_install_uninstall_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(NativeComponentManager, "is_elevated", staticmethod(lambda: True))
    calls: list[list[str]] = []
    mgr = NativeComponentManager(
        service_bin_path=r"C:\Program Files\Sentinel\SentinelService.exe",
        runner=_fake_runner(calls),
    )

    status = mgr.install()
    assert status.service_state == "RUNNING"
    assert status.driver_loaded is True
    joined = [" ".join(c) for c in calls]
    assert any(c.startswith("sc.exe create") for c in joined)
    assert any(c.startswith("sc.exe start") for c in joined)
    assert any(c.startswith("fltmc.exe load") for c in joined)

    calls.clear()
    status = mgr.uninstall()
    joined = [" ".join(c) for c in calls]
    assert any(c.startswith("sc.exe stop") for c in joined)
    assert any(c.startswith("fltmc.exe unload") for c in joined)
    assert any(c.startswith("sc.exe delete") for c in joined)


def test_native_component_manager_requires_elevation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(NativeComponentManager, "is_elevated", staticmethod(lambda: False))
    mgr = NativeComponentManager(runner=_fake_runner([]))
    with pytest.raises(NativeComponentError, match="elevated"):
        mgr.create_service(bin_path=r"C:\SentinelService.exe")
    with pytest.raises(NativeComponentError, match="elevated"):
        mgr.load_driver()


def test_native_component_manager_driver_load_failure_is_honest() -> None:
    def _runner(args: list[str]) -> tuple[int, str, str]:
        joined = " ".join(args)
        if joined.startswith("fltmc.exe load"):
            return 1, "", "ERROR: The system cannot find the file specified."
        if joined.startswith("fltmc.exe filters"):
            return 0, "Filter Name                     Num Instances    Altitude    Frame\n------------------------------  -------------  ------------  -----\nWdFilter                        5              328010       0\n", ""
        if joined.startswith("sc.exe"):
            return _fake_runner([])(args)
        return 1, "", f"unexpected args: {args}"

    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(NativeComponentManager, "is_elevated", staticmethod(lambda: True))
        mgr = NativeComponentManager(
            service_bin_path=r"C:\SentinelService.exe",
            runner=_runner,
        )
        status = mgr.install()
        assert status.service_state == "RUNNING"
        assert status.driver_loaded is False
        assert any("fltmc load" in n for n in status.notes)
    finally:
        monkeypatch.undo()


class _FakeHealthTransport(NativeServiceTransport):
    """In-memory transport returning a canned HEALTH_REPORT for every request."""

    def __init__(self) -> None:
        self.connected = False
        self.exchanges = 0

    def connect(self) -> bool:
        self.connected = True
        return True

    def close(self) -> None:
        self.connected = False

    def exchange(self, raw_request: bytes) -> bytes:
        self.exchanges += 1
        req = BinaryProtocolCodec.decode_ipc_message(raw_request)
        reply = ProtocolValidator.validate_message(
            {
                "protocol_version": 2,
                "message_type": MessageType.HEALTH_REPORT.value,
                "payload_length": 0,
                "request_id": req.request_id,
                "correlation_id": req.correlation_id,
                "timestamp_utc_ns": time.time_ns(),
                "flags": 0,
                "status_code": StatusCode.OK.value,
                "payload": {
                    "service_running": True,
                    "driver_connected": True,
                    "engine_connected": True,
                    "queue_depth": 0,
                    "queue_capacity": 256,
                    "active_policy_version": 1,
                    "policy_mode": "telemetry_only",
                    "events_received": 7,
                    "events_dispatched": 7,
                    "overflow_drops": 0,
                    "rejected_messages": 0,
                    "disconnect_count": 0,
                    "timeout_fallbacks": 0,
                },
            }
        )
        return BinaryProtocolCodec.encode_ipc_message(reply)


def _engine_with_parity(tmp_path: Path) -> tuple[SentinelEngine, _FakeHealthTransport]:
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    transport = _FakeHealthTransport()
    bridge = WindowsServiceBridge(transport=transport)
    correlator = WindowsEventCorrelator(bridge, engine)
    engine._parity_manager = WindowsDefenderParityManager(
        engine, bridge=bridge, correlator=correlator
    )
    return engine, transport


def test_engine_realtime_protection_lifecycle_and_health(tmp_path: Path) -> None:
    engine, transport = _engine_with_parity(tmp_path)
    try:
        assert engine.realtime_protection_active is False
        result = engine.start_realtime_protection()
        assert result["realtime_active"] is True
        assert result["service_running"] is True
        assert result["driver_connected"] is True
        assert engine.realtime_protection_active is True

        parity = engine.get_defender_parity_status()
        assert parity["service_running"] is True
        assert parity["driver_connected"] is True

        health = engine.get_protection_health()
        assert health.kernel_mode_verified is True
        assert health.defender_parity_mode == "kernel_minifilter_enforced"

        engine.stop_realtime_protection()
        assert engine.realtime_protection_active is False
        assert transport.connected is False
    finally:
        engine.shutdown()


def test_engine_parity_status_endpoint_shape(tmp_path: Path) -> None:
    engine, _transport = _engine_with_parity(tmp_path)
    try:
        engine.start_realtime_protection()
        parity = engine.get_defender_parity_status()
        for key in (
            "mode",
            "elam",
            "service_running",
            "driver_connected",
            "policy_mode",
            "cache_epoch",
            "amsi_scans_total",
            "amsi_detections_total",
            "wfp_events_inspected",
            "wfp_connections_blocked",
            "ob_handle_strips_total",
            "cm_registry_blocks_total",
            "metrics",
        ):
            assert key in parity, f"missing parity key: {key}"
        json.dumps(parity)  # must be JSON-serializable for REST/CLI consumers
    finally:
        engine.stop_realtime_protection()
        engine.shutdown()



def test_minifilter_post_operations_guard_draining_and_irql_before_work() -> None:
    """Post-op paths must not touch callback data at DISPATCH_LEVEL or while draining."""
    root = Path(__file__).resolve().parents[2]
    source = (root / "native/sentinel_minifilter/src/minifilter.c").read_text(
        encoding="utf-8"
    )

    callbacks = {
        "SentinelPostWrite": "SentinelRecordMetadataEvent",
        "SentinelPostCreate": "if (NT_SUCCESS(FltIsDirectory",
        "SentinelPostSetInformation": "SentinelRecordMetadataEvent",
        "SentinelPostCleanup": "SentinelRecordMetadataEvent",
    }
    for callback, first_operation in callbacks.items():
        start = source.index(f"{callback}(")
        body_start = source.index("{", start)
        depth = 1
        cursor = body_start + 1
        while depth and cursor < len(source):
            if source[cursor] == "{":
                depth += 1
            elif source[cursor] == "}":
                depth -= 1
            cursor += 1
        assert depth == 0, f"unterminated {callback}"
        body = source[body_start:cursor]
        draining_guard = body.index("FLTFL_POST_OPERATION_DRAINING")
        irql_guard = body.index("KeGetCurrentIrql() > APC_LEVEL")
        operation = body.index(first_operation)
        assert draining_guard < operation
        assert irql_guard < operation
