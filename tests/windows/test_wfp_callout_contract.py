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
        ("remote_ipv6", ctypes.c_uint8 * 16),
        ("remote_port", ctypes.c_uint16),
        ("protocol", ctypes.c_uint8),
        ("direction_outbound", ctypes.c_uint8),
        ("is_ipv6", ctypes.c_uint8),
        ("reserved_pad", ctypes.c_uint8 * 3),
        ("flags", ctypes.c_uint32),
        ("reserved_align", ctypes.c_uint32),
        ("flow_id", ctypes.c_uint64),
    ]


class _CtypesWfpIndicatorRule(ctypes.Structure):
    _fields_ = [
        ("match_type", ctypes.c_uint32),
        ("ipv4_be", ctypes.c_uint32),
        ("ipv6", ctypes.c_uint8 * 16),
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
        ("emergency_reverts", ctypes.c_uint64),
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
    printf("%zu %zu %zu %zu %zu %zu %zu %zu %zu\\n",
        sizeof(SentinelWfpConnectEvent),
        offsetof(SentinelWfpConnectEvent, remote_ipv6),
        offsetof(SentinelWfpConnectEvent, remote_port),
        offsetof(SentinelWfpConnectEvent, is_ipv6),
        offsetof(SentinelWfpConnectEvent, flow_id),
        sizeof(SentinelWfpIndicatorRule),
        offsetof(SentinelWfpIndicatorRule, ipv6),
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
        str(_CtypesWfpConnectEvent.remote_ipv6.offset),
        str(_CtypesWfpConnectEvent.remote_port.offset),
        str(_CtypesWfpConnectEvent.is_ipv6.offset),
        str(_CtypesWfpConnectEvent.flow_id.offset),
        str(ctypes.sizeof(_CtypesWfpIndicatorRule)),
        str(_CtypesWfpIndicatorRule.ipv6.offset),
        str(ctypes.sizeof(_CtypesWfpPolicyConfig)),
        str(ctypes.sizeof(_CtypesWfpMetrics)),
    ]


def test_wfp_wdk_packaging_files_and_inf_contracts() -> None:
    import xml.etree.ElementTree as ET

    wfp_dir = ROOT / "native" / "sentinel_wfp"
    vcxproj = wfp_dir / "sentinel_wfp.vcxproj"
    filters = wfp_dir / "sentinel_wfp.vcxproj.filters"
    pkgs = wfp_dir / "packages.config"
    inf_in = wfp_dir / "package" / "sentinel_wfp.inf.in"
    ps1 = wfp_dir / "package" / "sign_and_stage_wfp_driver.ps1"

    for p in (vcxproj, filters, pkgs, inf_in, ps1):
        assert p.is_file(), f"Missing WFP WDK packaging file: {p}"

    ET.fromstring(vcxproj.read_text(encoding="utf-8"))
    ET.fromstring(filters.read_text(encoding="utf-8"))
    ET.fromstring(pkgs.read_text(encoding="utf-8"))

    vcx_text = vcxproj.read_text(encoding="utf-8")
    assert "SENTINEL_WDK_BUILD" in vcx_text
    assert "NDIS630" in vcx_text
    assert "fwpkclnt.lib" in vcx_text

    inf_text = inf_in.read_text(encoding="utf-8")
    assert "ServiceType      = 1" in inf_text
    assert "StartType        = 3" in inf_text
    assert "CatalogFile = sentinel_wfp.cat" in inf_text

    ps1_text = ps1.read_text(encoding="utf-8")
    assert 'default_policy_mode = "audit_only"' in ps1_text
    assert "whql_attested = $false" in ps1_text
    assert "SentinelLabTestOnly" not in ps1_text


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


def test_registry_rollback_rest_api_and_remediation_binding(tmp_path: Path) -> None:
    import json
    import urllib.error
    import urllib.request

    from sentinel.service.server import SentinelLocalService

    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    svc = SentinelLocalService(
        engine=engine,
        vault_dir=tmp_path / "vault",
        host="127.0.0.1",
        port=0,
    )
    svc.start()
    try:
        assert engine.response_coordinator.remediation is not None
        res = engine.evaluate_registry_event(
            key_path=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            operation="set_value",
            value_name="BadRun",
            value_data="powershell -enc AAAA",
            process_name=r"C:\Temp\dropper.exe",
            prior_value_data="legit.exe",
        )
        snap_id = res["decision"]["snapshot_id"]
        assert snap_id.startswith("regsnap-")

        base_url = f"http://127.0.0.1:{svc.port}"
        headers = {
            "Authorization": f"Bearer {svc.auth_token}",
            "Content-Type": "application/json",
        }

        # Unauthorized call rejected
        req_unauth = urllib.request.Request(
            f"{base_url}/api/v1/registry/snapshots/{snap_id}/rollback",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_unauth:
            urllib.request.urlopen(req_unauth, timeout=5)  # nosec B310
        assert exc_unauth.value.code == 401

        # Unknown snapshot returns 404
        req_404 = urllib.request.Request(
            f"{base_url}/api/v1/registry/snapshots/regsnap-000000000000/rollback",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_404:
            urllib.request.urlopen(req_404, timeout=5)  # nosec B310
        assert exc_404.value.code == 404

        # Valid rollback returns 200 and updates state
        req_ok = urllib.request.Request(
            f"{base_url}/api/v1/registry/snapshots/{snap_id}/rollback",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:  # nosec B310
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
        assert body["restored"] is True
        assert body["snapshot"]["snapshot_id"] == snap_id
        assert body["snapshot"]["restored"] is True
    finally:
        svc.stop()
        engine.shutdown()


def test_correlator_propagates_signer_status_from_process_graph(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    bridge = WindowsServiceBridge()
    bridge.apply_policy(PolicySnapshot(policy_version=2, mode=PolicyMode.AUDIT_ONLY).signed())
    correlator = WindowsEventCorrelator(bridge, engine, coalesce_window_seconds=0.0)

    # Create spoofed unsigned svchost.exe in Temp
    correlator.process_message(
        DriverMessage(
            protocol_version=2,
            message_type=MessageType.PROCESS_EVENT,
            payload_length=0,
            request_id="req-sp1",
            correlation_id="corr-sp1",
            timestamp_utc_ns=200_000_000,
            flags=int(EventFlag.PROCESS_PROTECT),
            status_code=StatusCode.OK,
            payload={
                "process_event": {
                    "process_event": "create",
                    "process_id": 6001,
                    "create_time_100ns": 133700000000001000,
                    "parent_process_id": 1000,
                    "image_path": r"C:\Temp\svchost.exe",
                    "signer_status": "unsigned",
                    "timestamp_utc_ns": 200_000_000,
                }
            },
        )
    )
    spoof_rec = correlator.process_message(
        DriverMessage(
            protocol_version=2,
            message_type=MessageType.FILE_EVENT,
            payload_length=0,
            request_id="req-sp2",
            correlation_id="corr-sp1",
            timestamp_utc_ns=200_000_500,
            flags=int(EventFlag.PROCESS_PROTECT),
            status_code=StatusCode.OK,
            payload={
                "process_context": {
                    "process_id": 6001,
                    "create_time_100ns": 133700000000001000,
                    "image_path": r"C:\Temp\svchost.exe",
                },
                "registry_event": {
                    "hive": "HKLM",
                    "key_path": r"HKLM\System\CurrentControlSet\Services\EvilSvc",
                    "operation": "set_value",
                    "value_name": "ImagePath",
                    "value_data": r"C:\Temp\evil.exe",
                },
            },
        )
    )
    assert spoof_rec.policy_action == EventAction.AUDIT_LOG

    # Create verified signed TrustedInstaller in servicing directory
    correlator.process_message(
        DriverMessage(
            protocol_version=2,
            message_type=MessageType.PROCESS_EVENT,
            payload_length=0,
            request_id="req-ti1",
            correlation_id="corr-ti1",
            timestamp_utc_ns=200_001_000,
            flags=int(EventFlag.PROCESS_PROTECT),
            status_code=StatusCode.OK,
            payload={
                "process_event": {
                    "process_event": "create",
                    "process_id": 6002,
                    "create_time_100ns": 133700000000002000,
                    "parent_process_id": 1000,
                    "image_path": r"C:\Windows\servicing\TrustedInstaller.exe",
                    "signer_status": "signed_verified",
                    "signer_name": "Microsoft Windows",
                    "timestamp_utc_ns": 200_001_000,
                }
            },
        )
    )
    ti_rec = correlator.process_message(
        DriverMessage(
            protocol_version=2,
            message_type=MessageType.FILE_EVENT,
            payload_length=0,
            request_id="req-ti2",
            correlation_id="corr-ti1",
            timestamp_utc_ns=200_001_500,
            flags=int(EventFlag.PROCESS_PROTECT),
            status_code=StatusCode.OK,
            payload={
                "process_context": {
                    "process_id": 6002,
                    "create_time_100ns": 133700000000002000,
                    "image_path": r"C:\Windows\servicing\TrustedInstaller.exe",
                },
                "registry_event": {
                    "hive": "HKLM",
                    "key_path": r"HKLM\System\CurrentControlSet\Services\wuauserv",
                    "operation": "set_value",
                    "value_name": "ImagePath",
                    "value_data": r"C:\Windows\System32\svchost.exe -k netsvcs",
                },
            },
        )
    )
    assert ti_rec.policy_action == EventAction.ALLOW

    correlator.close()
    engine.shutdown()


def test_wfp_lab_script_and_ioctl_client_files() -> None:
    lab_ps1 = ROOT / "native" / "sentinel_wfp" / "package" / "wfp_lab_verify.ps1"
    assert lab_ps1.is_file()
    text = lab_ps1.read_text(encoding="utf-8")
    assert "testsigning" in text
    assert "sentinel_wfp_lab_test.cer" in text
    assert "sc.exe start sentinel_wfp" in text
    assert (ROOT / "native" / "sentinel_service" / "include" / "wfp_ioctl_client.h").is_file()
    assert (ROOT / "native" / "sentinel_service" / "src" / "wfp_ioctl_client.c").is_file()


def test_wfp_rules_rest_and_cli_controls(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import json
    import urllib.error
    import urllib.request

    from sentinel.cli.main import main as cli_main
    from sentinel.service.server import SentinelLocalService

    store = DefinitionStore(tmp_path / "defs.db")
    engine = SentinelEngine(definition_store=store)
    svc = SentinelLocalService(
        engine=engine,
        vault_dir=tmp_path / "vault",
        host="127.0.0.1",
        port=0,
    )
    svc.start()
    try:
        base_url = f"http://127.0.0.1:{svc.port}"
        headers = {
            "Authorization": f"Bearer {svc.auth_token}",
            "Content-Type": "application/json",
        }

        # Unauthorized POST rejected
        req_unauth = urllib.request.Request(
            f"{base_url}/api/v1/wfp/rules",
            data=json.dumps({"match_type": "port", "value": 8443}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_unauth:
            urllib.request.urlopen(req_unauth, timeout=5)  # nosec B310
        assert exc_unauth.value.code == 401

        # Invalid IP rejected with 400
        req_bad = urllib.request.Request(
            f"{base_url}/api/v1/wfp/rules",
            data=json.dumps({"match_type": "ipv4", "value": "999.999.999.999"}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_bad:
            urllib.request.urlopen(req_bad, timeout=5)  # nosec B310
        assert exc_bad.value.code == 400

        # Valid port + IPv4 + IPv6 rules accepted
        for payload in (
            {"match_type": "port", "value": 8443, "label": "Lab port"},
            {"match_type": "ipv4", "value": "203.0.113.10", "label": "Lab IPv4"},
            {"match_type": "ipv6", "value": "2001:0db8::1", "label": "Lab IPv6"},
        ):
            req = urllib.request.Request(
                f"{base_url}/api/v1/wfp/rules",
                data=json.dumps(payload).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310
                assert resp.status == 200
                body = json.loads(resp.read().decode("utf-8"))
                assert body["status"]["active_mode"] == "audit_only"
                assert body["status"]["driver_validated"] is False

        # GET status returns all 3 rules
        req_status = urllib.request.Request(f"{base_url}/api/v1/wfp/status", headers=headers)
        with urllib.request.urlopen(req_status, timeout=5) as resp:  # nosec B310
            assert resp.status == 200
            status_body = json.loads(resp.read().decode("utf-8"))
        assert status_body["rule_count"] == 3
        first_id = status_body["rules"][0]["rule_id"]

        # Verify custom IPv6 rule alerts in audit_only mode without blocking
        dec = engine._get_parity_manager().wfp.evaluate_connection(
            process_id=4242,
            remote_addr="2001:db8::1",
            remote_port=443,
            enforce=False,
        )
        assert dec.allowed is True
        assert "IPv6" in dec.reason

        # Delete existing rule -> 200; delete again -> 404
        req_del = urllib.request.Request(
            f"{base_url}/api/v1/wfp/rules/{first_id}/delete",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req_del, timeout=5) as resp:  # nosec B310
            assert resp.status == 200
            del_body = json.loads(resp.read().decode("utf-8"))
        assert del_body["removed"] is True
        assert del_body["status"]["rule_count"] == 2

        with pytest.raises(urllib.error.HTTPError) as exc_404:
            urllib.request.urlopen(req_del, timeout=5)  # nosec B310
        assert exc_404.value.code == 404

        # Emergency audit revert increments counter and locks bridge into audit_only even if enforce=True
        req_em = urllib.request.Request(
            f"{base_url}/api/v1/wfp/emergency-audit",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req_em, timeout=5) as resp:  # nosec B310
            assert resp.status == 200
            em_body = json.loads(resp.read().decode("utf-8"))
        assert em_body["active_mode"] == "audit_only"
        assert em_body["emergency_reverts"] == 1

        dec_locked = engine._get_parity_manager().wfp.evaluate_connection(
            process_id=4242,
            remote_addr="2001:db8::1",
            remote_port=443,
            enforce=True,
        )
        assert dec_locked.allowed is True
        assert "IPv6" in dec_locked.reason
    finally:
        svc.stop()
        engine.shutdown()

    # CLI smoke test for WFP subcommands
    assert cli_main(["protection", "wfp-status", "--json"]) == 0
    cli_status = json.loads(capsys.readouterr().out)
    assert cli_status["active_mode"] == "audit_only"
    assert cli_status["driver_validated"] is False

    assert cli_main(["protection", "wfp-add-rule", "ipv6", "2001:db8::2", "--rule-id", "77", "--json"]) == 0
    added = json.loads(capsys.readouterr().out)
    assert added["rule"]["rule_id"] == 77

    assert cli_main(["protection", "wfp-emergency-audit", "--json"]) == 0
    em_cli = json.loads(capsys.readouterr().out)
    assert em_cli["emergency_reverts"] >= 1


