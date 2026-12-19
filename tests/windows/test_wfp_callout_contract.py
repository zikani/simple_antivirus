"""Contract, ABI, and end-to-end correlation tests for WFP callout, process chains, and registry rollback."""

from __future__ import annotations

import ctypes
import shutil
import subprocess  # nosec B404
from pathlib import Path

import pytest

from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.capability_registry import CapabilityRegistry
from sentinel.engine.integrations.incident_timeline import ResponseStage
from sentinel.engine.integrations.windows_events import EventAction, WindowsEventCorrelator
from sentinel.engine.integrations.windows_service import (
    DriverMessage,
    EventFlag,
    FileIdentity,
    MessageType,
    PolicyMode,
    PolicySnapshot,
    StatusCode,
    WindowsServiceBridge,
)
from sentinel.engine.intelligence.definitions import DefinitionStore

ROOT = Path(__file__).resolve().parents[2]


class _CtypesWfpConnectEvent(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("protocol_version", ctypes.c_uint32),
        ("timestamp_utc_ns", ctypes.c_uint64),
        ("create_time_100ns", ctypes.c_uint64),
        ("process_id", ctypes.c_uint32),
        ("remote_ipv4_be", ctypes.c_uint32),
        ("remote_port", ctypes.c_uint16),
        ("protocol", ctypes.c_uint8),
        ("direction_outbound", ctypes.c_uint8),
        ("flags", ctypes.c_uint32),
        ("flow_id", ctypes.c_uint64),
    ]


class _CtypesWfpIndicatorRule(ctypes.Structure):
    _fields_ = [
        ("match_type", ctypes.c_uint32),
        ("ipv4_be", ctypes.c_uint32),
        ("port", ctypes.c_uint16),
        ("enabled", ctypes.c_uint16),
        ("rule_id", ctypes.c_uint32),
    ]


class _CtypesWfpPolicyConfig(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("protocol_version", ctypes.c_uint32),
        ("policy_version", ctypes.c_uint32),
        ("mode", ctypes.c_uint32),
        ("service_timeout_ms", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


class _CtypesWfpMetrics(ctypes.Structure):
    _fields_ = [
        ("events_inspected", ctypes.c_uint64),
        ("audit_alerts", ctypes.c_uint64),
        ("blocked_connections", ctypes.c_uint64),
        ("timeout_permits", ctypes.c_uint64),
        ("active_mode", ctypes.c_uint32),
        ("active_policy_version", ctypes.c_uint32),
        ("service_connected", ctypes.c_uint32),
        ("rule_count", ctypes.c_uint32),
    ]


def test_wfp_native_c_contracts_and_ctypes_abi(tmp_path: Path) -> None:
    wfp_inc = ROOT / "native" / "sentinel_wfp" / "include"
    wfp_src = ROOT / "native" / "sentinel_wfp" / "src" / "wfp_callout.c"
    wfp_test = ROOT / "native" / "sentinel_wfp" / "tests" / "test_wfp_contracts.c"
    assert (wfp_inc / "wfp_callout_protocol.h").is_file()
    assert wfp_src.is_file()
    assert wfp_test.is_file()

    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc not installed in environment")

    exe_bin = tmp_path / "test_wfp_contracts"
    subprocess.run(  # nosec B603
        [
            gcc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pedantic",
            "-I",
            str(wfp_inc),
            str(wfp_src),
            str(wfp_test),
            "-o",
            str(exe_bin),
        ],
        check=True,
    )
    res = subprocess.run([str(exe_bin)], capture_output=True, text=True, check=True)  # nosec B603
    assert "passed" in res.stdout.lower()

    abi_src = tmp_path / "wfp_abi_check.c"
    abi_src.write_text(
        """
#include "wfp_callout_protocol.h"
#include <stddef.h>
#include <stdio.h>
int main(void) {
    printf("%zu %zu %zu %zu %zu %zu\\n",
        sizeof(SentinelWfpConnectEvent),
        offsetof(SentinelWfpConnectEvent, remote_port),
        offsetof(SentinelWfpConnectEvent, flow_id),
        sizeof(SentinelWfpIndicatorRule),
        sizeof(SentinelWfpPolicyConfig),
        sizeof(SentinelWfpMetrics));
    return 0;
}
""",
        encoding="utf-8",
    )
    abi_bin = tmp_path / "wfp_abi_check"
    subprocess.run(  # nosec B603
        [gcc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(wfp_inc), str(abi_src), "-o", str(abi_bin)],
        check=True,
    )
    out = subprocess.run([str(abi_bin)], capture_output=True, text=True, check=True).stdout.strip().split()  # nosec B603
    assert out == [
        str(ctypes.sizeof(_CtypesWfpConnectEvent)),
        str(_CtypesWfpConnectEvent.remote_port.offset),
        str(_CtypesWfpConnectEvent.flow_id.offset),
        str(ctypes.sizeof(_CtypesWfpIndicatorRule)),
        str(ctypes.sizeof(_CtypesWfpPolicyConfig)),
        str(ctypes.sizeof(_CtypesWfpMetrics)),
    ]


def test_correlator_wfp_network_process_chains_and_registry_rollback(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    bridge = WindowsServiceBridge()
    bridge.apply_policy(
        PolicySnapshot(policy_version=2, mode=PolicyMode.AUDIT_ONLY).signed()
    )
    assert bridge.active_policy.mode == PolicyMode.AUDIT_ONLY
    correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=0.0)
    correlator.response_coordinator.rate_limit_window_seconds = 0.0

    # 1. Process creation from PowerShell / Temp context
    proc_msg = DriverMessage(
        protocol_version=2,
        message_type=MessageType.PROCESS_EVENT,
        payload_length=0,
        request_id="req-p1",
        correlation_id="corr-chain-1",
        timestamp_utc_ns=100_000_000,
        flags=int(EventFlag.PROCESS_PROTECT),
        status_code=StatusCode.OK,
        payload={
            "process_event": {
                "process_event": "create",
                "process_id": 5150,
                "create_time_100ns": 133700000000000000,
                "parent_process_id": 1200,
                "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "timestamp_utc_ns": 100_000_000,
            }
        },
    )
    correlator.process_message(proc_msg)

    # 2. Suspicious registry autorun modification captures reversible snapshot ID
    reg_msg = DriverMessage(
        protocol_version=2,
        message_type=MessageType.FILE_EVENT,
        payload_length=0,
        request_id="req-r1",
        correlation_id="corr-chain-1",
        timestamp_utc_ns=100_000_500,
        flags=int(EventFlag.PROCESS_PROTECT),
        status_code=StatusCode.OK,
        payload={
            "process_context": {
                "process_id": 5150,
                "create_time_100ns": 133700000000000000,
                "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            },
            "registry_event": {
                "hive": "HKCU",
                "key_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "operation": "set_value",
                "value_name": "Updater",
                "value_data": "powershell -enc SQBFAFgA",
            },
        },
    )
    reg_rec = correlator.process_message(reg_msg)
    assert reg_rec.policy_action == EventAction.AUDIT_LOG

    snapshots = engine.get_registry_rollback_snapshots()
    assert len(snapshots) == 1
    snap_id = snapshots[0]["snapshot_id"]
    assert snapshots[0]["restored"] is False

    # 3. Dropped benign script file correlated to same process generation
    payload_file = tmp_path / "stage.ps1"
    payload_file.write_text("Write-Output 'ok'\n", encoding="utf-8")
    st = payload_file.stat()
    file_msg = DriverMessage(
        protocol_version=2,
        message_type=MessageType.FILE_EVENT,
        payload_length=0,
        request_id="req-f1",
        correlation_id="corr-chain-1",
        timestamp_utc_ns=100_001_000,
        flags=0,
        status_code=StatusCode.OK,
        file_identity=FileIdentity(
            path=str(payload_file),
            volume_serial=int(st.st_dev),
            file_id=f"{st.st_ino:016x}",
            size_bytes=int(st.st_size),
            mtime_ns=int(st.st_mtime_ns),
        ),
        payload={
            "process_context": {
                "process_id": 5150,
                "create_time_100ns": 133700000000000000,
                "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            }
        },
    )
    correlator.process_message(file_msg)

    # 4. Outbound network connection on C2 port 4444 in AUDIT_ONLY mode logs alert without hard block
    net_msg = DriverMessage(
        protocol_version=2,
        message_type=MessageType.FILE_EVENT,
        payload_length=0,
        request_id="req-n1",
        correlation_id="corr-chain-1",
        timestamp_utc_ns=100_002_000,
        flags=int(EventFlag.NETWORK_CONNECT),
        status_code=StatusCode.OK,
        payload={
            "process_context": {
                "process_id": 5150,
                "create_time_100ns": 133700000000000000,
                "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            },
            "network_event": {
                "remote_addr": "198.51.100.42",
                "remote_port": 4444,
                "outbound": True,
            },
        },
    )
    net_rec = correlator.process_message(net_msg)
    assert net_rec.policy_action == EventAction.AUDIT_LOG
    assert "4444" in net_rec.reason
    assert correlator.wfp.events_inspected == 1
    assert correlator.wfp.connections_blocked == 0

    chains = correlator.process_graph.evaluate_behavioral_chains(5150, 133700000000000000)
    chain_ids = {c["chain_id"] for c in chains}
    assert "CHAIN_PERSISTENCE_FROM_TEMP_OR_SCRIPT" in chain_ids
    assert "CHAIN_MULTI_VECTOR_STAGING" in chain_ids

    metrics = correlator.get_metrics()
    assert metrics.behavior_chains_detected >= 2

    tl_net = engine.incident_timeline.query(event_type="network_connect")
    assert len(tl_net) == 1
    assert tl_net[0].stage == ResponseStage.ALERT.value

    tl_chains = engine.incident_timeline.query(event_type="behavior_chain")
    assert len(tl_chains) >= 2

    tl_reg = engine.incident_timeline.query(event_type="registry_op")
    assert len(tl_reg) == 1
    assert tl_reg[0].remediation_id == snap_id

    rb = engine.rollback_registry_snapshot(snap_id)
    assert rb["restored"] is True
    assert rb["snapshot"]["restored"] is True
    assert engine.get_registry_rollback_snapshots()[0]["restored"] is True

    # Verify CONTROLLED_ENFORCE denies suspicious WFP port deterministically
    bridge.apply_policy(
        PolicySnapshot(policy_version=3, mode=PolicyMode.CONTROLLED_ENFORCE).signed()
    )
    net_msg_enforce = DriverMessage(
        protocol_version=2,
        message_type=MessageType.FILE_EVENT,
        payload_length=0,
        request_id="req-n2",
        correlation_id="corr-chain-1",
        timestamp_utc_ns=100_003_000,
        flags=int(EventFlag.NETWORK_CONNECT),
        status_code=StatusCode.OK,
        payload={
            "process_context": {
                "process_id": 5150,
                "create_time_100ns": 133700000000000000,
                "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            },
            "network_event": {
                "remote_addr": "198.51.100.42",
                "remote_port": 4444,
                "outbound": True,
            },
        },
    )
    enforce_rec = correlator.process_message(net_msg_enforce)
    assert enforce_rec.policy_action == EventAction.DENY
    assert correlator.wfp.connections_blocked == 1

    # Verify capability matrix keeps WFP kernel validation strictly honest (False)
    cap_report = CapabilityRegistry.collect(engine=engine, repo_root=ROOT)
    wfp_cap = cap_report.get("wfp_network_bridge")
    assert wfp_cap is not None
    assert wfp_cap.implemented is True
    assert wfp_cap.validated is False
    assert "native/sentinel_wfp" in wfp_cap.validation_evidence

    correlator.close()
    engine.shutdown()
