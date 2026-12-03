"""End-to-end tests for Workstream I: headless CLI and authenticated local REST daemon."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sentinel.cli.main import EXIT_CLEAN, EXIT_ERROR, EXIT_INCOMPLETE, EXIT_THREAT, main as cli_main
from sentinel.core.constants import EICAR_STRING
from sentinel.engine.api import SentinelEngine
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.response.quarantine import RecoverableQuarantineService
from sentinel.engine.scanning.cache import ScanCache
from sentinel.service.server import SentinelLocalService


def _http_json(
    url: str,
    *,
    method: str = "GET",
    token: str | None = None,
    payload: dict | None = None,
) -> tuple[int, dict]:
    headers: dict[str, str] = {}
    data: bytes | None = None
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_cli_zero_pyqt_import_check(tmp_path: Path):
    """Verify running CLI commands never imports PyQt6 or sentinel.ui."""
    clean_file = tmp_path / "note.txt"
    clean_file.write_text("clean text for cli subprocess check", encoding="utf-8")
    code = (
        "import sys; "
        "from sentinel.cli.main import main; "
        f"rc = main(['--definitions-db', {str(tmp_path / 'defs.db')!r}, '--cache-db', {str(tmp_path / 'cache.db')!r}, 'scan', {str(clean_file)!r}, '--json']); "
        "assert 'PyQt6' not in sys.modules and 'sentinel.ui' not in sys.modules; "
        "raise SystemExit(rc)"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == EXIT_CLEAN, proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["summary"]["clean"] == 1


def test_cli_scan_exit_codes_update_and_quarantine(tmp_path: Path, capsys):
    from datetime import datetime, timedelta, timezone

    defs_db = tmp_path / "defs.db"
    cache_db = tmp_path / "cache.db"
    vault_dir = tmp_path / "vault"

    # 1. version & status
    assert cli_main(["--definitions-db", str(defs_db), "--cache-db", str(cache_db), "--vault-dir", str(vault_dir), "version", "--json"]) == EXIT_CLEAN
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["engine_version"]

    assert cli_main(["--definitions-db", str(defs_db), "--cache-db", str(cache_db), "--vault-dir", str(vault_dir), "status", "--json"]) == EXIT_CLEAN
    stat_out = json.loads(capsys.readouterr().out)
    assert len(stat_out["detectors"]) >= 8

    # 2. Clean scan -> 0
    clean_f = tmp_path / "ok.txt"
    clean_f.write_text("totally clean file", encoding="utf-8")
    assert cli_main(["--definitions-db", str(defs_db), "--cache-db", str(cache_db), "scan", str(clean_f), "--profile", "quick", "--json"]) == EXIT_CLEAN
    capsys.readouterr()

    # 3. EICAR scan -> 1
    eicar_f = tmp_path / "eicar.com"
    eicar_f.write_bytes(EICAR_STRING)
    assert cli_main(["--definitions-db", str(defs_db), "--cache-db", str(cache_db), "scan", str(eicar_f), "--json"]) == EXIT_THREAT
    capsys.readouterr()

    # 4. Encrypted zip (incomplete, no threat) -> 2
    enc_zip = tmp_path / "enc.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("secret.txt", b"dummy")
    raw = bytearray(buf.getvalue())
    raw[6] |= 0x01
    cd_idx = raw.find(b"PK\x01\x02")
    raw[cd_idx + 8] |= 0x01
    enc_zip.write_bytes(bytes(raw))
    assert cli_main(["--definitions-db", str(defs_db), "--cache-db", str(cache_db), "scan", str(enc_zip), "--json"]) == EXIT_INCOMPLETE
    capsys.readouterr()

    # 5. Missing target -> 3
    assert cli_main(["--definitions-db", str(defs_db), "--cache-db", str(cache_db), "scan", str(tmp_path / "missing.txt"), "--json"]) == EXIT_ERROR
    capsys.readouterr()

    # 6. Signed manifest update via CLI
    priv = Ed25519PrivateKey.generate()
    pub_pem = tmp_path / "pub.pem"
    pub_pem.write_bytes(priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    manifest_file = tmp_path / "manifest.json"
    now = datetime.now(timezone.utc)
    manifest = DefinitionManifest(
        version="99.0.0",
        created_at=(now - timedelta(minutes=5)).isoformat(),
        expires_at=(now + timedelta(days=10)).isoformat(),
        payload_sha256="",
        entries=[
            {
                "sha256": "a" * 64,
                "category": "trojan",
                "family": "Test.Cli.Sample",
                "source": "CLI Test",
                "version": "99.0.0",
            }
        ],
    ).sign_ed25519(priv, key_id="cli-test-key")
    manifest_file.write_text(json.dumps(manifest.to_dict(), indent=2), encoding="utf-8")

    assert (
        cli_main([
            "--definitions-db", str(defs_db),
            "--cache-db", str(cache_db),
            "update",
            "--file", str(manifest_file),
            "--pubkey", str(pub_pem),
            "--json",
        ])
        == EXIT_CLEAN
    )
    upd_out = json.loads(capsys.readouterr().out)
    assert upd_out["version"] == "99.0.0"

    # 7. Quarantine list & restore via CLI
    q_svc = RecoverableQuarantineService(vault_dir)
    q_sample = tmp_path / "q_target.txt"
    q_sample.write_text("quarantined sample", encoding="utf-8")
    entry = q_svc.isolate(q_sample, verdict="malicious", reason="Test.Threat")
    assert not q_sample.exists()

    assert cli_main(["--vault-dir", str(vault_dir), "quarantine", "list", "--json"]) == EXIT_CLEAN
    q_list = json.loads(capsys.readouterr().out)
    assert q_list["count"] == 1
    assert q_list["items"][0]["entry_id"] == entry.entry_id

    assert cli_main(["--vault-dir", str(vault_dir), "quarantine", "restore", entry.entry_id, "--json"]) == EXIT_CLEAN
    q_rest = json.loads(capsys.readouterr().out)
    assert Path(q_rest["restored_path"]).exists()


def test_local_service_auth_scans_definitions_and_quarantine(tmp_path: Path):
    # Loopback bind protection check
    with pytest.raises(ValueError):
        SentinelLocalService(host="0.0.0.0", port=0)

    vault_dir = tmp_path / "vault"
    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    eicar_f = tmp_path / "eicar.bin"
    eicar_f.write_bytes(EICAR_STRING)

    try:
        with SentinelLocalService(
            engine=engine,
            vault_dir=vault_dir,
            host="127.0.0.1",
            port=0,
            max_queued_jobs=2,
        ) as svc:
            base = f"http://127.0.0.1:{svc.port}"
            tok = svc.auth_token

            # Unauthenticated health OK, protected routes 401
            st_h, health = _http_json(f"{base}/api/v1/health")
            assert st_h == 200
            assert health["status"] == "ok"

            st_unauth, _ = _http_json(f"{base}/api/v1/status")
            assert st_unauth == 401

            st_auth, status = _http_json(f"{base}/api/v1/status", token=tok)
            assert st_auth == 200
            assert len(status["detectors"]) >= 8

            # Submit scan job and wait for completion
            st_sub, job = _http_json(
                f"{base}/api/v1/scans",
                method="POST",
                token=tok,
                payload={"target": str(eicar_f), "profile": "deep"},
            )
            assert st_sub == 202
            scan_id = job["scan_id"]

            deadline = time.monotonic() + 10.0
            final_job = job
            while time.monotonic() < deadline:
                st_poll, final_job = _http_json(f"{base}/api/v1/scans/{scan_id}", token=tok)
                assert st_poll == 200
                if final_job["status"] in ("completed", "failed", "cancelled"):
                    break
                time.sleep(0.05)

            assert final_job["status"] == "completed"
            assert final_job["summary"]["test_artifact"] == 1

            # Verify /api/v1/threats populated
            st_thr, thr_body = _http_json(f"{base}/api/v1/threats", token=tok)
            assert st_thr == 200
            assert len(thr_body["threats"]) >= 1

            # Definitions endpoint
            st_def, def_body = _http_json(f"{base}/api/v1/definitions", token=tok)
            assert st_def == 200
            assert "health" in def_body and "audit" in def_body

            # Quarantine list & restore via API
            q_svc = RecoverableQuarantineService(vault_dir)
            q_entry = q_svc.isolate(eicar_f, verdict="test_artifact", reason="EICAR.Test")
            st_ql, ql_body = _http_json(f"{base}/api/v1/quarantine", token=tok)
            assert st_ql == 200
            assert ql_body["count"] == 1

            st_qr, qr_body = _http_json(
                f"{base}/api/v1/quarantine/{q_entry.entry_id}/restore",
                method="POST",
                token=tok,
                payload={"overwrite": True},
            )
            assert st_qr == 200
            assert Path(qr_body["restored_path"]).exists()

            # Cancel endpoint works on newly submitted or completed job (returns 200 or handles missing 404)
            st_404, _ = _http_json(f"{base}/api/v1/scans/does_not_exist/cancel", method="POST", token=tok, payload={})
            assert st_404 == 404
    finally:
        engine.shutdown()
