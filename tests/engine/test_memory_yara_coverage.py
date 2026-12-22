"""Tests for memory-scoped YARA filtering, cooperative cancellation, coverage metrics, CLI & REST routes."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from sentinel.cli.main import main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.yara_engine import YaraDetector
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import CancellationToken, FileOutcome, Verdict
from sentinel.engine.scanning.memory_scanner import (
    ProcessMemoryRegion,
    ProcessMemorySnapshot,
)
from sentinel.service.server import SentinelLocalService


def test_yara_scope_filtering_for_memory_vs_file(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    store.add_yara_rule(
        rule_name="mem_only_shellcode_probe",
        rule_content=(
            'rule mem_only_shellcode_probe { '
            'meta: severity="high" scope="memory" category="yara_malware" '
            'strings: $a = "SENTINEL_MEM_PROBE_MAGIC" '
            'condition: $a }'
        ),
        severity="high",
        family="MemProbe",
        source="qa",
        review_status="verified",
    )
    store.add_yara_rule(
        rule_name="file_only_artifact_probe",
        rule_content=(
            'rule file_only_artifact_probe { '
            'meta: severity="high" scope="file" category="yara_malware" '
            'strings: $a = "SENTINEL_FILE_PROBE_MAGIC" '
            'condition: $a }'
        ),
        severity="high",
        family="FileProbe",
        source="qa",
        review_status="verified",
    )

    detector = YaraDetector(store)
    payload = b"prefix SENTINEL_MEM_PROBE_MAGIC SENTINEL_FILE_PROBE_MAGIC suffix"

    mem_ev = detector.scan_memory_buffer(
        payload,
        pid=4321,
        region_perms="rwxp",
        region_label="[anon]",
    )
    assert [e.identifier for e in mem_ev] == ["mem_only_shellcode_probe"]
    assert mem_ev[0].category == "memory_yara_malware"
    assert mem_ev[0].metadata["scan_scope"] == "memory"
    assert mem_ev[0].confidence == "high"
    assert mem_ev[0].metadata["confidence"] == "high"

    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(payload)
    engine = SentinelEngine(definition_store=store, detectors=[detector])
    try:
        f_res = engine.scan_file(file_path, use_cache=False)
        assert [e.identifier for e in f_res.evidence] == ["file_only_artifact_probe"]

        # Process memory scan triggers ONLY memory-scoped rule and tracks coverage metrics
        snap = ProcessMemorySnapshot(
            pid=4321,
            create_time_100ns=133800000000999999,
            process_image=r"C:\Temp\suspect.exe",
            regions=(
                ProcessMemoryRegion(0x200000, len(payload), "rwxp", "[anon]", payload),
            ),
            candidate_regions=2,
            skipped_protection_regions=1,
        )
        m_res = engine.scan_process_memory(
            4321,
            region_reader=lambda *_a: snap,
        )
        assert m_res.verdict == Verdict.MALICIOUS
        assert any(e.identifier == "mem_only_shellcode_probe" for e in m_res.evidence)
        assert m_res.regions_total_candidate == 2
        assert m_res.regions_skipped_protection == 1
        assert m_res.coverage_ratio == 0.5
        assert m_res.create_time_100ns == 133800000000999999
    finally:
        engine.shutdown()


def test_memory_scan_cooperative_cancellation_and_timeout_tracking() -> None:
    engine = SentinelEngine.default()
    try:
        tok = CancellationToken()
        tok.cancel()
        res_pre = engine.scan_process_memory(os.getpid(), cancellation_token=tok)
        assert res_pre.status == FileOutcome.CANCELLED
        assert res_pre.cancelled is True
        assert res_pre.inspection_complete is False
        assert res_pre.auto_containment_eligible is False

        # Mid-scan cancellation after first region
        tok2 = CancellationToken()
        snap = ProcessMemorySnapshot(
            pid=9001,
            regions=(
                ProcessMemoryRegion(0x1000, 64, "rw-p", "[heap]", b"harmless" * 8),
                ProcessMemoryRegion(0x2000, 64, "rw-p", "[heap]", b"more" * 16),
            ),
            candidate_regions=2,
        )

        orig_scan_buf = engine.scan_buffer

        def cancelling_scanner(data: bytes, **kwargs):
            r = orig_scan_buf(data, **kwargs)
            tok2.cancel()
            return r

        from sentinel.engine.scanning.memory_scanner import scan_process_memory

        res_mid = scan_process_memory(
            9001,
            cancelling_scanner,
            region_reader=lambda *_a: snap,
            cancellation_token=tok2,
        )
        assert res_mid.status == FileOutcome.CANCELLED
        assert res_mid.cancelled is True
        assert res_mid.regions_scanned == 1
        assert res_mid.coverage_ratio == 0.5
        assert res_mid.auto_containment_eligible is False
    finally:
        engine.shutdown()


def test_cli_and_rest_api_capabilities_timeline_audit_and_process_scan(
    tmp_path: Path, capsys
) -> None:
    assert cli_main(["protection", "capabilities", "--json"]) == 0
    caps = json.loads(capsys.readouterr().out)
    assert "summary" in caps
    assert any(c["capability_id"] == "registry_protection" and c["mode"] == "audit_only" for c in caps["capabilities"])

    assert cli_main(["protection", "timeline", "--limit", "10", "--json"]) == 0
    tl = json.loads(capsys.readouterr().out)
    assert "summary" in tl and "events" in tl

    assert cli_main(["protection", "audit-registry", "--json"]) == 0
    reg_audit = json.loads(capsys.readouterr().out)
    assert reg_audit["enforce_mode"] is False
    assert reg_audit["mismatches"] == 0

    svc = SentinelLocalService(vault_dir=tmp_path / "vault", host="127.0.0.1", port=0)
    svc.start()
    try:
        headers = {"Authorization": f"Bearer {svc.auth_token}"}

        with urlopen(Request(f"http://127.0.0.1:{svc.port}/api/v1/capabilities", headers=headers), timeout=5) as r:
            rest_caps = json.loads(r.read().decode("utf-8"))
        assert rest_caps["summary"]["total"] == caps["summary"]["total"]

        post_req = Request(
            f"http://127.0.0.1:{svc.port}/api/v1/scan/process",
            headers={**headers, "Content-Type": "application/json"},
            data=json.dumps(
                {
                    "pid": os.getpid(),
                    "max_regions": 2,
                    "max_bytes_per_region": 4096,
                    "total_max_bytes": 8192,
                }
            ).encode("utf-8"),
            method="POST",
        )
        with urlopen(post_req, timeout=10) as r:
            proc_scan = json.loads(r.read().decode("utf-8"))
        assert proc_scan["pid"] == os.getpid()
        assert "coverage_ratio" in proc_scan

        # Invalid limit returns 400
        with pytest.raises(HTTPError) as err_info:
            urlopen(Request(f"http://127.0.0.1:{svc.port}/api/v1/timeline?limit=abc", headers=headers), timeout=5)
        assert err_info.value.code == 400

        with urlopen(Request(f"http://127.0.0.1:{svc.port}/api/v1/timeline?limit=5", headers=headers), timeout=5) as r:
            rest_tl = json.loads(r.read().decode("utf-8"))
        assert rest_tl["summary"]["total_recorded"] >= 1
    finally:
        svc.stop()
