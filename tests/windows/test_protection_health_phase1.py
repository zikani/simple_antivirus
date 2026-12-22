"""Regression tests for Windows Integration Plan Phase 1, WDI-008, and Section 7."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.request import Request, urlopen

from sentinel.cli.main import main as cli_main
from sentinel.core.realtime import ProtectionHealth, RealTimeProtection
from sentinel.engine.integrations.protection_health import aggregate_protection_health
from sentinel.engine.integrations.windows_security_center import (
    PRODUCT_STATE_ENABLED,
    DEFAULT_PRODUCT_GUID,
    RegistrationState,
    SecurityCenterProduct,
    WindowsProtectionStatus,
)
from sentinel.service.server import SentinelLocalService


def test_missing_native_components_cannot_claim_system_wide_coverage(tmp_path: Path) -> None:
    rt = RealTimeProtection(
        queue_maxsize=16,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=tmp_path / "rt.db",
        native_probe=lambda: {
            "service_healthy": False,
            "driver_healthy": False,
            "ipc_connected": False,
            "notes": ["Native service absent"],
        },
    )
    assert rt.enable() is True
    try:
        health = rt.get_health()
        assert health["state"] == ProtectionHealth.ACTIVE.value
        assert health["native_service_healthy"] is False
        assert health["native_driver_healthy"] is False
        assert health["system_wide_coverage"] is False
        assert health["kernel_mode_verified"] is False
        assert health["coverage_scope"] == "user_mode_watched_folders"

        unified = aggregate_protection_health(engine=rt._engine, realtime_health=health)
        assert unified.system_wide_coverage is False
        assert unified.coverage_scope == "user_mode_watched_folders"
    finally:
        rt.disable()


def test_wdi008_degrades_on_stale_defs_update_failure_remediation_and_queue_saturation(
    tmp_path: Path, monkeypatch
) -> None:
    rt = RealTimeProtection(
        queue_maxsize=8,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=tmp_path / "rt.db",
        native_probe=lambda: {"service_healthy": False, "driver_healthy": False, "ipc_connected": False},
    )
    assert rt.enable() is True
    try:
        assert rt.get_health()["state"] == ProtectionHealth.ACTIVE.value

        # 1) Update failure -> DEGRADED, recovery -> ACTIVE
        rt.record_update_result(False, "ed25519 signature verification rejected")
        h_upd = rt.get_health()
        assert h_upd["state"] == ProtectionHealth.DEGRADED.value
        assert h_upd["update_healthy"] is False
        assert "definition_update_failed" in h_upd["reasons"]

        rt.record_update_result(True)
        assert rt.get_health()["state"] == ProtectionHealth.ACTIVE.value

        # 2) Remediation / quarantine outage -> DEGRADED, clear -> ACTIVE
        rt.set_remediation_error("quarantine vault read-only")
        h_rem = rt.get_health()
        assert h_rem["state"] == ProtectionHealth.DEGRADED.value
        assert h_rem["remediation_ready"] is False
        assert "remediation_unavailable" in h_rem["reasons"]

        rt.set_remediation_error(None)
        assert rt.get_health()["state"] == ProtectionHealth.ACTIVE.value

        # 3) Stale definitions -> DEGRADED
        orig_get_def_health = rt._engine.get_definition_health
        monkeypatch.setattr(
            rt._engine,
            "get_definition_health",
            lambda **kw: {**orig_get_def_health(**kw), "freshness": "stale"},
        )
        h_stale = rt.get_health()
        assert h_stale["state"] == ProtectionHealth.DEGRADED.value
        assert h_stale["definitions_current"] is False
        assert "definitions_stale" in h_stale["reasons"]

        # 4) Empty definitions -> ERROR
        monkeypatch.setattr(
            rt._engine,
            "get_definition_health",
            lambda **kw: {**orig_get_def_health(**kw), "freshness": "empty"},
        )
        h_empty = rt.get_health()
        assert h_empty["state"] == ProtectionHealth.ERROR.value
        assert "definitions_empty" in h_empty["reasons"]
        monkeypatch.setattr(rt._engine, "get_definition_health", orig_get_def_health)

        # 5) Queue saturation -> DEGRADED
        rt._stop_worker()
        # Stop the worker, then drain any events queued by the filesystem
        # observer before constructing the deterministic saturated-queue case.
        while True:
            try:
                rt._event_queue.get_nowait()
            except Exception:
                break
            else:
                rt._event_queue.task_done()
        for i in range(rt._queue_maxsize):
            rt._event_queue.put_nowait(tmp_path / f"q_{i}.txt")
        h_sat = rt.get_health()
        assert h_sat["queue_saturated"] is True
        assert "event_queue_saturated" in h_sat["reasons"]
        assert h_sat["state"] == ProtectionHealth.DEGRADED.value
    finally:
        # Drain queued dummy items before clean disable
        while not rt._event_queue.empty():
            try:
                rt._event_queue.get_nowait()
                rt._event_queue.task_done()
            except Exception:
                break
        rt.disable()


def test_status_page_distinguishes_section7_facts_and_never_collapses_status(
    tmp_path: Path, status_page
) -> None:
    rt = RealTimeProtection(
        queue_maxsize=16,
        debounce_seconds=0.0,
        startup_reconcile=False,
        recovery_db_path=tmp_path / "ui_rt.db",
        native_probe=lambda: {"service_healthy": False, "driver_healthy": False, "ipc_connected": False},
    )
    assert rt.enable() is True
    orig_rt = status_page.main_window.realtime
    orig_win = status_page._windows_status
    status_page.main_window.realtime = rt
    try:
        # Compatible alongside Defender: Sentinel user-mode active, NOT registered, Defender active
        win_alongside = WindowsProtectionStatus(
            platform="win32",
            os_supported=True,
            is_elevated=False,
            registration_supported=False,
            registration_state=RegistrationState.NOT_REGISTERED.value,
            sentinel_protection_state="active",
            definitions_current=True,
            realtime_pipeline_healthy=True,
            native_service_healthy=False,
            native_driver_healthy=False,
            defender_realtime_state="enabled",
            defender_realtime_enabled=True,
            defender_tamper_protected=True,
            primary_av_confirmed=False,
            wmi_visible=False,
            os_build="10.0.22631.4169",
        )
        status_page.set_windows_status(win_alongside)
        assert status_page.hero_title.text() == "Sentinel protection active"
        assert "your device is protected" not in status_page.hero_title.text().lower()
        assert status_page.ring.status_lbl.text() != "Protected"
        assert status_page.sentinel_fact_lbl[1].text() == "Active (user-mode)"
        assert status_page.win_reg_fact_lbl[1].text() == "Not registered"
        assert status_page.primary_av_fact_lbl[1].text() == "Not primary"
        assert status_page.defender_fact_lbl[1].text() == "Active"

        # Confirmed primary registration + kernel driver active
        rt_kernel = RealTimeProtection(
            queue_maxsize=16,
            debounce_seconds=0.0,
            startup_reconcile=False,
            recovery_db_path=tmp_path / "ui_rt_kernel.db",
            native_probe=lambda: {"service_healthy": True, "driver_healthy": True, "ipc_connected": True},
        )
        assert rt_kernel.enable() is True
        try:
            status_page.main_window.realtime = rt_kernel
            win_primary = WindowsProtectionStatus(
                platform="win32",
                os_supported=True,
                is_elevated=True,
                registration_supported=True,
                registration_state=RegistrationState.PRIMARY_CONFIRMED.value,
                sentinel_protection_state="active",
                definitions_current=True,
                realtime_pipeline_healthy=True,
                native_service_healthy=True,
                native_driver_healthy=True,
                defender_realtime_state="disabled",
                defender_realtime_enabled=False,
                defender_tamper_protected=True,
                primary_av_confirmed=True,
                wmi_visible=True,
                os_build="10.0.26200.9818",
                products=(
                    SecurityCenterProduct(
                        display_name="Sentinel Security Suite",
                        instance_guid=DEFAULT_PRODUCT_GUID,
                        product_state=PRODUCT_STATE_ENABLED,
                    ),
                ),
            )
            status_page.set_windows_status(win_primary)
            assert status_page.sentinel_fact_lbl[1].text() == "Active (kernel + user)"
            assert status_page.win_reg_fact_lbl[1].text() == "Confirmed"
            assert status_page.primary_av_fact_lbl[1].text() == "Confirmed"
            assert status_page.defender_fact_lbl[1].text() == "Disabled"

            # Degraded update collapses neither primary claim nor degraded warning
            rt_kernel.record_update_result(False, "feed timeout")
            status_page._update_protection_state()
            assert status_page.hero_title.text() == "Protection health degraded"
            assert status_page.sentinel_fact_lbl[1].text() == "Degraded"
        finally:
            rt_kernel.disable()
    finally:
        status_page.main_window.realtime = orig_rt
        status_page._windows_status = orig_win
        rt.disable()


def test_cli_and_rest_api_protection_health_share_unified_model(tmp_path: Path, capsys) -> None:
    assert cli_main(["protection", "health", "--json"]) == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert "unified_status" in cli_payload
    assert cli_payload["unified_status"]["system_wide_coverage"] is False

    svc = SentinelLocalService(vault_dir=tmp_path / "vault", host="127.0.0.1", port=0)
    svc.start()
    try:
        headers = {"Authorization": f"Bearer {svc.auth_token}"}
        with urlopen(
            Request(f"http://127.0.0.1:{svc.port}/api/v1/protection/health", headers=headers),
            timeout=5,
        ) as resp:
            rest_health = json.loads(resp.read().decode("utf-8"))
        assert rest_health["state"] == cli_payload["unified_status"]["state"]
        assert rest_health["system_wide_coverage"] is False
        assert "windows_registration_state" in rest_health

        with urlopen(
            Request(f"http://127.0.0.1:{svc.port}/api/v1/windows/capabilities", headers=headers),
            timeout=5,
        ) as resp:
            caps = json.loads(resp.read().decode("utf-8"))
        assert caps["registration_supported"] is False
    finally:
        svc.stop()
