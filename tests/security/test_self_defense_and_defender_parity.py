"""Tests for AV self-protection (TamperLock, SDDL, Watchdog, Manifest) and Defender K1-K5 parity."""

from __future__ import annotations

import http.client
import json
from pathlib import Path

import pytest

from sentinel.cli.main import EXIT_CLEAN, EXIT_ERROR, main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import EICAR_STRING
from sentinel.engine.integrations.windows_events import (
    ProcessObProtectionGuard,
    WindowsDefenderParityManager,
    WindowsPolicyEngine,
)
from sentinel.engine.integrations.windows_service import (
    AMSIScanBridge,
    AmsiResultCode,
    ELAMBootStatusVerifier,
    WFPNetworkMonitorBridge,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.response.tamper import (
    SentinelRuntimeIntegrityManifest,
    ServiceWatchdogMonitor,
    TamperGuard,
    TamperLockError,
    TamperProtectionLock,
    generate_windows_hardened_sddl,
    verify_windows_sddl,
)
from sentinel.service.server import SentinelLocalService


def test_tamper_lock_sddl_manifest_and_watchdog(tmp_path: Path) -> None:
    # 1. Windows Defender hardened SDDL ACL generation & verification
    sddl = generate_windows_hardened_sddl()
    ok, issues = verify_windows_sddl(sddl)
    assert ok is True, f"SDDL issues: {issues}"
    weak_ok, weak_issues = verify_windows_sddl("D:(A;;GA;;;WD)")
    assert weak_ok is False
    assert len(weak_issues) >= 2

    # 2. TamperProtectionLock lifecycle & brute-force lockout
    lock_file = tmp_path / "tamper_lock.json"
    lock = TamperProtectionLock(lock_file)
    assert lock.is_enabled is False

    with pytest.raises(ValueError):
        lock.enable("short")

    lock.enable("CorrectHorse123!")
    assert lock.is_enabled is True

    # Persistence across instances
    reloaded = TamperProtectionLock(lock_file)
    assert reloaded.is_enabled is True
    assert reloaded.verify_passphrase("CorrectHorse123!") is True
    assert reloaded.verify_passphrase("WrongSecret") is False

    # Fail closed & brute-force lockout after 5 consecutive failures
    for _ in range(4):
        assert reloaded.verify_passphrase("BadAttempt") is False
    assert reloaded.is_locked_out is True
    with pytest.raises(TamperLockError):
        reloaded.require_authorized("CorrectHorse123!", action="pause av")

    # Fresh instance resets transient in-memory lockout window; verify disable flow
    lock2 = TamperProtectionLock(lock_file)
    assert lock2.disable("CorrectHorse123!") is True
    assert lock2.is_enabled is False

    # 3. Runtime SHA-256 manifest checks
    code_root = tmp_path / "app"
    (code_root / "sentinel").mkdir(parents=True)
    mod_file = code_root / "sentinel" / "core.py"
    mod_file.write_text("PROTECTION = True\n", encoding="utf-8")
    expected = SentinelRuntimeIntegrityManifest.capture(code_root, ["sentinel/core.py"])
    ok_m, mism = SentinelRuntimeIntegrityManifest.verify(code_root, expected)
    assert ok_m is True and mism == []

    mod_file.write_text("PROTECTION = False\n", encoding="utf-8")
    ok_bad, mism_bad = SentinelRuntimeIntegrityManifest.verify(code_root, expected)
    assert ok_bad is False
    assert any("modified protected module" in m for m in mism_bad)

    # 4. Watchdog + unified TamperGuard report
    watchdog = ServiceWatchdogMonitor(max_stale_seconds=5.0)
    watchdog.register_service("sentinel_engine")
    assert watchdog.check_health()[0] is True
    watchdog.record_unexpected_stop("sentinel_engine")

    guard = TamperGuard(
        runtime_root=code_root,
        expected_manifest=expected,
        tamper_lock=lock2,
        watchdog=watchdog,
    )
    report = guard.verify(repair=False)
    assert report.healthy is False
    assert any("runtime_integrity" in issue for issue in report.issues)
    assert any("service_watchdog" in issue for issue in report.issues)


def test_defender_parity_k1_to_k5_bridges_and_ob_cm_guards(tmp_path: Path) -> None:
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    try:
        mgr = WindowsDefenderParityManager(engine)

        # K3: AMSI buffer scan
        clean_amsi = mgr.inspect_amsi_buffer("Get-Date", app_name="PowerShell", content_name="ok.ps1")
        assert clean_amsi.amsi_result == AmsiResultCode.CLEAN
        assert clean_amsi.blocked is False

        eicar_amsi = mgr.inspect_amsi_buffer(EICAR_STRING, app_name="WSH", content_name="bad.vbs")
        assert eicar_amsi.amsi_result == AmsiResultCode.DETECTED
        assert eicar_amsi.blocked is True

        # K4: WFP network connection checks
        engine.definition_store.add_indicator("malicious_domains", "c2.evil-example.invalid", "test")
        allowed = mgr.wfp.evaluate_connection(
            process_id=1234, remote_addr="93.184.216.34", remote_port=443, remote_host="example.org", enforce=True
        )
        assert allowed.allowed is True

        blocked = mgr.wfp.evaluate_connection(
            process_id=1234,
            remote_addr="203.0.113.10",
            remote_port=4444,
            remote_host="c2.evil-example.invalid",
            enforce=True,
        )
        assert blocked.allowed is False
        assert "Suspicious C2 port" in blocked.reason

        # K2: ProcessObProtectionGuard handle stripping & registry guard
        stripped = mgr.ob_guard.evaluate_handle_request(
            target_process=r"C:\Program Files\Sentinel\SentinelService.exe",
            caller_process=r"C:\Users\Public\untrusted.exe",
            desired_access=0x001F_FFFF,
            caller_is_system=False,
        )
        assert stripped.stripped is True
        assert (stripped.granted_access & ProcessObProtectionGuard.OB_STRIP_MASK) == 0

        reg_ok, _ = mgr.ob_guard.check_registry_write(
            r"HKLM\SYSTEM\CurrentControlSet\Services\SentinelService\ImagePath",
            caller_is_trusted=False,
        )
        assert reg_ok is False

        # K1: ELAM verifier & verdict cache epoch invalidation
        elam = ELAMBootStatusVerifier.check()
        assert elam.elam_driver_present is True
        assert elam.inf_configured is True

        epoch_before = mgr.correlator.policy_engine.cache_epoch
        epoch_after = mgr.invalidate_verdict_cache(reason="unit_test")
        assert epoch_after == epoch_before + 1

        status = mgr.parity_status()
        assert status["amsi_scans_total"] == 2
        assert status["amsi_detections_total"] == 1
        assert status["wfp_connections_blocked"] == 1
        assert status["ob_handle_strips_total"] == 1
        assert status["cm_registry_blocks_total"] == 1
    finally:
        engine.shutdown()


def test_tamper_cli_and_rest_security_endpoints(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "defs.db"
    # Seed DB first
    eng = SentinelEngine.default(definitions_db_path=db_path)
    eng.shutdown()

    assert (
        cli_main(
            [
                "--definitions-db",
                str(db_path),
                "--json",
                "tamper",
                "enable",
                "--passphrase",
                "SentinelAdmin99!",
            ]
        )
        == EXIT_CLEAN
    )
    en_out = json.loads(capsys.readouterr().out)
    assert en_out["enabled"] is True

    assert cli_main(["--definitions-db", str(db_path), "--json", "tamper", "verify"]) == EXIT_CLEAN
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["healthy"] is True
    assert ver_out["tamper_lock"]["enabled"] is True

    # Wrong passphrase fails closed
    assert (
        cli_main(
            [
                "--definitions-db",
                str(db_path),
                "--json",
                "tamper",
                "disable",
                "--passphrase",
                "WrongPassphrase",
            ]
        )
        == EXIT_ERROR
    )
    _ = capsys.readouterr()

    # Correct passphrase disables cleanly via REST service as well
    engine = SentinelEngine.default(definitions_db_path=db_path)
    with SentinelLocalService(engine=engine, vault_dir=tmp_path / "vault", port=0) as svc:
        headers = {
            "Authorization": f"Bearer {svc.auth_token}",
            "Content-Type": "application/json",
        }
        conn = http.client.HTTPConnection("127.0.0.1", svc.port, timeout=5)
        try:
            conn.request("GET", "/api/v1/security/self-defense", headers=headers)
            resp = conn.getresponse()
            assert resp.status == 200
            sd = json.loads(resp.read().decode("utf-8"))
            assert sd["healthy"] is True
            assert sd["tamper_lock"]["enabled"] is True

            conn.request(
                "POST",
                "/api/v1/security/tamper-lock",
                body=json.dumps({"action": "disable", "passphrase": "SentinelAdmin99!"}),
                headers=headers,
            )
            resp = conn.getresponse()
            assert resp.status == 200
            dis = json.loads(resp.read().decode("utf-8"))
            assert dis["enabled"] is False
        finally:
            conn.close()
    engine.shutdown()
