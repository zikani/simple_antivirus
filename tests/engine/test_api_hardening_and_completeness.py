"""Tests for P0 REST API hardening, license strict-lint, windows_service split, and incomplete scan surfacing."""

from __future__ import annotations

import http.client
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sentinel.core.database import Database
from sentinel.core.models import ScanReport, ScanType
from sentinel.engine.models import (
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    ScanSummary,
    Verdict,
)
from sentinel.service.server import RateLimitConfig, SentinelLocalService

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _req(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    # Windows hosted runners can be substantially slower while the local
    # service initializes its scan worker and SQLite-backed health snapshot.
    conn = http.client.HTTPConnection(host, port, timeout=30)
    try:
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, json.loads(data) if data else {}
    finally:
        conn.close()


def test_rest_api_strict_schemas_path_jail_host_guard_and_rate_limit(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    good_file = allowed / "ok.txt"
    good_file.write_text("benign", encoding="utf-8")
    outside_file = outside / "secret.txt"
    outside_file.write_text("outside", encoding="utf-8")

    with pytest.raises(ValueError, match="min 16"):
        SentinelLocalService(
            host="0.0.0.0",
            port=0,
            allow_remote=True,
            auth_token="too-short",
        )

    rate_cfg = RateLimitConfig(
        enabled=True,
        window_seconds=60.0,
        read_limit=5,
        mutation_limit=10,
        sensitive_limit=4,
        health_limit=10,
    )
    with SentinelLocalService(
        vault_dir=tmp_path / "vault",
        port=0,
        auth_token="test-hardening-token-123456",
        allowed_roots=[allowed],
        rate_limit=rate_cfg,
    ) as svc:
        auth = {"Authorization": "Bearer test-hardening-token-123456"}

        # 1) Reject non-loopback Host header (DNS rebinding guard)
        st, _, _ = _req(
            svc.host, svc.port, "GET", "/api/v1/health", headers={"Host": "evil.example.com"}
        )
        assert st == 403

        # 2) Reject unknown/unexpected JSON keys on POST endpoints
        st, _, payload = _req(
            svc.host,
            svc.port,
            "POST",
            "/api/v1/scans",
            body={"target": str(good_file), "unexpected_key": True},
            headers=auth,
        )
        assert st == 400
        assert "Unexpected" in payload["error"]

        st, _, _ = _req(
            svc.host,
            svc.port,
            "POST",
            "/api/v1/scan/buffer",
            body={"content": "hello", "extra": 1},
            headers=auth,
        )
        assert st == 400

        st, _, _ = _req(
            svc.host,
            svc.port,
            "POST",
            "/api/v1/security/tamper-lock",
            body={"action": "status", "bogus": "x"},
            headers=auth,
        )
        assert st == 400

        # 3) Path jail: block outside root, traversal, and /proc
        st, _, payload = _req(
            svc.host,
            svc.port,
            "POST",
            "/api/v1/scans",
            body={"target": str(outside_file)},
            headers=auth,
        )
        assert st == 400
        assert "outside allowed" in payload["error"]

        st, _, _ = _req(
            svc.host,
            svc.port,
            "POST",
            "/api/v1/scans",
            body={"target": str(allowed / ".." / "outside" / "secret.txt")},
            headers=auth,
        )
        assert st == 400

        if sys.platform != "win32":
            st, _, _ = _req(
                svc.host,
                svc.port,
                "POST",
                "/api/v1/scans",
                body={"target": "/proc/version"},
                headers=auth,
            )
            assert st == 400

        # Inside allowed_roots succeeds
        st, _, job_payload = _req(
            svc.host,
            svc.port,
            "POST",
            "/api/v1/scans",
            body={"target": str(good_file)},
            headers=auth,
        )
        assert st == 202
        assert "incomplete_reasons" in job_payload

        # 4) Reject malformed/unknown/duplicate query params
        st, _, _ = _req(svc.host, svc.port, "GET", "/api/v1/timeline?unknown=1", headers=auth)
        assert st == 400
        st, _, _ = _req(svc.host, svc.port, "GET", "/api/v1/timeline?severity=bogus", headers=auth)
        assert st == 400
        st, _, _ = _req(
            svc.host, svc.port, "GET", "/api/v1/process-graph?include_exited=maybe", headers=auth
        )
        assert st == 400
        st, _, _ = _req(
            svc.host, svc.port, "GET", "/api/v1/diagnostics?timeline_limit=1&timeline_limit=2", headers=auth
        )
        assert st == 400

        # 5) Rate limiting triggers 429 + Retry-After on read bucket (limit=5, already used 4)
        st_ok, _, _ = _req(svc.host, svc.port, "GET", "/api/v1/status", headers=auth)
        assert st_ok == 200
        st_429, hdrs_429, body_429 = _req(svc.host, svc.port, "GET", "/api/v1/status", headers=auth)
        assert st_429 == 429
        assert int(hdrs_429.get("retry-after", "0")) >= 1
        assert "Rate limit" in body_429["error"]


def test_windows_service_modular_facade_parity() -> None:
    import sentinel.engine.integrations.windows as wpkg
    import sentinel.engine.integrations.windows_service as ws

    assert len(ws.__all__) >= 50
    for name in ws.__all__:
        assert getattr(ws, name) is getattr(wpkg, name), f"Mismatch for {name}"


def test_validate_definitions_strict_lint_passes() -> None:
    proc = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "validate_definitions.py"), "--check-docs", "--strict-lint"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "WARNING" not in proc.stderr


def test_scan_summary_and_database_surface_incomplete_reasons(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    summary = ScanSummary()
    summary.record_result(
        FileScanResult(
            path=tmp_path / "locked.bin",
            status=FileOutcome.INACCESSIBLE,
            verdict=Verdict.UNKNOWN,
            inspection_complete=False,
            completeness=InspectionCompleteness.PARTIAL,
            reason="Permission denied",
            incomplete_reasons=["permission_denied"],
        )
    )
    summary.record_result(
        FileScanResult(
            path=tmp_path / "timeout.zip",
            status=FileOutcome.ERROR,
            verdict=Verdict.UNKNOWN,
            inspection_complete=False,
            completeness=InspectionCompleteness.PARTIAL,
            reason="Archive timeout",
            incomplete_reasons=["archive_timeout"],
        )
    )
    d_failed = summary.to_dict()
    assert d_failed["inspection_complete"] is False
    assert d_failed["completeness"] == "failed"
    assert d_failed["incomplete_reason_counts"] == {"permission_denied": 1, "archive_timeout": 1}

    summary.record_result(
        FileScanResult(
            path=tmp_path / "clean.txt",
            status=FileOutcome.CLEAN,
            verdict=Verdict.CLEAN,
            inspection_complete=True,
            completeness=InspectionCompleteness.COMPLETE,
        )
    )
    d = summary.to_dict()
    assert d["inspection_complete"] is False
    assert d["completeness"] == "partial"
    assert d["incomplete_reason_counts"] == {"permission_denied": 1, "archive_timeout": 1}

    # Verify DB migration & persistence of completeness metadata
    monkeypatch.setattr("sentinel.core.database.database_path", lambda: tmp_path / "sentinel.db")
    db = Database()
    now = datetime.now()
    db.add_scan_history(
        "custom",
        10,
        0,
        1.5,
        now,
        now,
        completeness="partial",
        incomplete_files=2,
        incomplete_summary="permission_denied (1), archive_timeout (1)",
    )
    rows = db.get_scan_history(5)
    assert len(rows) == 1
    assert rows[0].completeness == "partial"
    assert rows[0].incomplete_files == 2
    assert "permission_denied" in rows[0].incomplete_summary


def test_scans_page_surfaces_incomplete_outcome_banner_and_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtWidgets import QApplication

    from sentinel.ui.pages.scans_page import ScansPage

    _app = QApplication.instance() or QApplication([])
    monkeypatch.setattr("sentinel.core.database.database_path", lambda: tmp_path / "ui.db")
    db = Database()

    main_win = MagicMock()
    main_win.db = db
    main_win.logger = MagicMock()
    main_win.scheduler = MagicMock()
    main_win.scheduler.get_all_schedules.return_value = []
    main_win.scheduler.get_upcoming_scans.return_value = []
    main_win.pages = {}

    page = ScansPage(main_win)
    now = datetime.now()
    report = ScanReport(
        scan_type=ScanType.CUSTOM,
        files_checked=4,
        threats_found=0,
        duration_seconds=2.0,
        started_at=now,
        finished_at=now,
        inspection_complete=False,
        completeness="partial",
        cancelled=False,
        incomplete_files=2,
        inaccessible_files=1,
        error_files=1,
        incomplete_reasons={"permission_denied": 1, "archive_timeout": 1},
        incomplete_items=[
            {"path": "/tmp/locked.bin", "status": "inaccessible", "reason": "permission_denied"},
            {"path": "/tmp/bad.zip", "status": "error", "reason": "archive_timeout"},
        ],
    )
    page._on_scan_finished(report)

    assert "Scan incomplete" in page.progress_title.text()
    assert not page.completeness_banner.isHidden()
    assert "do not treat 0 threats as clean" in page.completeness_banner.text()
    assert "permission_denied" in page.completeness_banner.text()
    assert not page.incomplete_section.isHidden()
    assert page.incomplete_table.rowCount() == 2
    assert page.history_table.columnCount() == 6
    assert "Partial" in page.history_table.item(0, 4).text()
