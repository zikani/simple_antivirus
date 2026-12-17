"""Tests for machine-readable CapabilityRegistry truth separation and exact C<->Python ABI layout."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from sentinel.engine.api import SentinelEngine
from sentinel.engine.integrations.capability_registry import CapabilityRegistry
from sentinel.engine.integrations.windows_service import BinaryProtocolCodec


def test_capability_registry_keeps_truth_axes_separate() -> None:
    engine = SentinelEngine.default()
    try:
        report = CapabilityRegistry.collect(engine=engine, include_windows_diagnostics=False)
        payload = report.to_dict()

        assert payload["summary"]["total"] >= 12
        assert payload["summary"]["unvalidated_or_blocked"] >= 4

        file_scanners = report.get("file_scanners")
        assert file_scanners is not None
        assert file_scanners.implemented is True
        assert file_scanners.running is True
        assert file_scanners.healthy is True
        assert file_scanners.validated is True
        assert file_scanners.mode == "active"

        reg_prot = report.get("registry_protection")
        assert reg_prot is not None
        assert reg_prot.implemented is True
        assert reg_prot.mode == "audit_only"
        assert "audit-only" in " ".join(reg_prot.reasons).lower()

        minifilter = report.get("minifilter_driver")
        assert minifilter is not None
        assert minifilter.implemented is True
        assert minifilter.validated is False
        assert minifilter.mode == "implemented_not_validated"

        native_svc = report.get("native_service")
        assert native_svc is not None
        assert native_svc.implemented is True
        assert native_svc.validated is False
        assert native_svc.mode == "implemented_not_validated"

        elam = report.get("elam_ppl_boot")
        assert elam is not None
        assert elam.implemented is True
        assert elam.validated is False
        assert elam.mode == "implemented_not_validated"

        wsc = report.get("wsc_mvi_registration")
        assert wsc is not None
        assert wsc.registered is False
        assert wsc.validated is False
        assert wsc.mode == "blocked"

        disinf = report.get("automatic_disinfection")
        assert disinf is not None
        assert disinf.implemented is False
        assert disinf.validated is False
        assert disinf.mode == "deferred"

        # Real counters only — no fabricated telemetry values
        assert isinstance(payload["telemetry"]["timeline"], dict)
        assert payload["telemetry"]["registry"]["enforce_mode"] is False
    finally:
        engine.shutdown()


def test_c_header_abi_matches_python_ctypes_offsets_and_sizes(tmp_path: Path) -> None:
    gcc_bin = shutil.which("gcc")
    if gcc_bin is None:
        pytest.skip("gcc not installed in environment")

    repo_root = Path(__file__).resolve().parents[2]
    include_svc = repo_root / "native" / "sentinel_service" / "include"
    include_mf = repo_root / "native" / "sentinel_minifilter" / "include"
    assert (include_svc / "sentinel_protocol.h").is_file()
    assert (include_mf / "minifilter_protocol.h").is_file()

    c_probe = tmp_path / "abi_probe.c"
    c_exe = tmp_path / "abi_probe"
    c_probe.write_text(
        r"""
#include <stddef.h>
#include <stdio.h>
#include "sentinel_protocol.h"
#include "sentinel_service.h"
#include "minifilter_protocol.h"

int main(void) {
    printf("{\n");
    printf("  \"SentinelMessageHeader\": {\"size\": %zu, \"offsets\": {\"magic\": %zu, \"protocol_version\": %zu, \"message_type\": %zu, \"payload_length\": %zu, \"flags\": %zu, \"status_code\": %zu, \"timestamp_utc_ns\": %zu, \"request_id\": %zu, \"correlation_id\": %zu}},\n",
        sizeof(SentinelMessageHeader),
        offsetof(SentinelMessageHeader, magic),
        offsetof(SentinelMessageHeader, protocol_version),
        offsetof(SentinelMessageHeader, message_type),
        offsetof(SentinelMessageHeader, payload_length),
        offsetof(SentinelMessageHeader, flags),
        offsetof(SentinelMessageHeader, status_code),
        offsetof(SentinelMessageHeader, timestamp_utc_ns),
        offsetof(SentinelMessageHeader, request_id),
        offsetof(SentinelMessageHeader, correlation_id));
    printf("  \"SentinelFileIdentity\": {\"size\": %zu, \"offsets\": {\"volume_serial\": %zu, \"size_bytes\": %zu, \"mtime_ns\": %zu, \"is_reparse_point\": %zu, \"is_ads\": %zu, \"file_id\": %zu, \"path\": %zu}},\n",
        sizeof(SentinelFileIdentity),
        offsetof(SentinelFileIdentity, volume_serial),
        offsetof(SentinelFileIdentity, size_bytes),
        offsetof(SentinelFileIdentity, mtime_ns),
        offsetof(SentinelFileIdentity, is_reparse_point),
        offsetof(SentinelFileIdentity, is_ads),
        offsetof(SentinelFileIdentity, file_id),
        offsetof(SentinelFileIdentity, path));
    printf("  \"SentinelIpcMessage\": {\"size\": %zu, \"offsets\": {\"header\": %zu, \"has_file_identity\": %zu, \"reserved\": %zu, \"file_identity\": %zu, \"payload\": %zu}},\n",
        sizeof(SentinelIpcMessage),
        offsetof(SentinelIpcMessage, header),
        offsetof(SentinelIpcMessage, has_file_identity),
        offsetof(SentinelIpcMessage, reserved),
        offsetof(SentinelIpcMessage, file_identity),
        offsetof(SentinelIpcMessage, payload));
    printf("  \"SentinelPolicySnapshot\": {\"size\": %zu, \"offsets\": {\"protocol_version\": %zu, \"policy_version\": %zu, \"mode\": %zu, \"decision_deadline_ms\": %zu, \"timeout_fallback\": %zu, \"cache_ttl_seconds\": %zu, \"enforce_known_malicious_only\": %zu}},\n",
        sizeof(SentinelPolicySnapshot),
        offsetof(SentinelPolicySnapshot, protocol_version),
        offsetof(SentinelPolicySnapshot, policy_version),
        offsetof(SentinelPolicySnapshot, mode),
        offsetof(SentinelPolicySnapshot, decision_deadline_ms),
        offsetof(SentinelPolicySnapshot, timeout_fallback),
        offsetof(SentinelPolicySnapshot, cache_ttl_seconds),
        offsetof(SentinelPolicySnapshot, enforce_known_malicious_only));
    printf("  \"SentinelServiceHealth\": {\"size\": %zu, \"offsets\": {\"service_running\": %zu, \"driver_connected\": %zu, \"engine_connected\": %zu, \"queue_depth\": %zu, \"queue_capacity\": %zu, \"active_policy_version\": %zu, \"policy_mode\": %zu, \"events_received\": %zu, \"events_dispatched\": %zu, \"overflow_drops\": %zu, \"rejected_messages\": %zu, \"disconnect_count\": %zu, \"timeout_fallbacks\": %zu}},\n",
        sizeof(SentinelServiceHealth),
        offsetof(SentinelServiceHealth, service_running),
        offsetof(SentinelServiceHealth, driver_connected),
        offsetof(SentinelServiceHealth, engine_connected),
        offsetof(SentinelServiceHealth, queue_depth),
        offsetof(SentinelServiceHealth, queue_capacity),
        offsetof(SentinelServiceHealth, active_policy_version),
        offsetof(SentinelServiceHealth, policy_mode),
        offsetof(SentinelServiceHealth, events_received),
        offsetof(SentinelServiceHealth, events_dispatched),
        offsetof(SentinelServiceHealth, overflow_drops),
        offsetof(SentinelServiceHealth, rejected_messages),
        offsetof(SentinelServiceHealth, disconnect_count),
        offsetof(SentinelServiceHealth, timeout_fallbacks));
    printf("  \"SentinelDriverRecordWire\": {\"size\": %zu, \"offsets\": {\"magic\": %zu, \"protocol_version\": %zu, \"operation\": %zu, \"flags\": %zu, \"timestamp_utc_ns\": %zu, \"volume_serial\": %zu, \"file_size_bytes\": %zu, \"mtime_ns\": %zu, \"create_time_100ns\": %zu, \"process_id\": %zu, \"parent_process_id\": %zu, \"is_reparse_point\": %zu, \"is_ads\": %zu, \"path_chars\": %zu, \"reserved\": %zu, \"path_utf16\": %zu}}\n",
        sizeof(SentinelDriverRecordWire),
        offsetof(SentinelDriverRecordWire, magic),
        offsetof(SentinelDriverRecordWire, protocol_version),
        offsetof(SentinelDriverRecordWire, operation),
        offsetof(SentinelDriverRecordWire, flags),
        offsetof(SentinelDriverRecordWire, timestamp_utc_ns),
        offsetof(SentinelDriverRecordWire, volume_serial),
        offsetof(SentinelDriverRecordWire, file_size_bytes),
        offsetof(SentinelDriverRecordWire, mtime_ns),
        offsetof(SentinelDriverRecordWire, create_time_100ns),
        offsetof(SentinelDriverRecordWire, process_id),
        offsetof(SentinelDriverRecordWire, parent_process_id),
        offsetof(SentinelDriverRecordWire, is_reparse_point),
        offsetof(SentinelDriverRecordWire, is_ads),
        offsetof(SentinelDriverRecordWire, path_chars),
        offsetof(SentinelDriverRecordWire, reserved),
        offsetof(SentinelDriverRecordWire, path_utf16));
    printf("}\n");
    return 0;
}
""",
        encoding="utf-8",
    )

    subprocess.run(
        [
            gcc_bin,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{include_svc}",
            f"-I{include_mf}",
            str(c_probe),
            "-o",
            str(c_exe),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    proc = subprocess.run([str(c_exe)], check=True, capture_output=True, text=True)
    c_layout = json.loads(proc.stdout)
    py_layout = BinaryProtocolCodec.abi_layout()

    assert set(c_layout.keys()) == set(py_layout.keys())
    for struct_name, expected in c_layout.items():
        assert py_layout[struct_name]["size"] == expected["size"], struct_name
        assert py_layout[struct_name]["offsets"] == expected["offsets"], struct_name
