"""Comprehensive tests for backup-first cure, ONNX PE ML, Authenticode, dual cache, clamd socket, REST/CLI/UI & legal provenance."""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
import socket
import struct
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace

from PyQt6.QtWidgets import QPushButton
import pytest

from sentinel.cli.main import EXIT_CLEAN, EXIT_ERROR, main as cli_main
from sentinel.core.database import Database
from sentinel.core.logger import ActivityLogger
from sentinel.core.quarantine import QuarantineManager
from sentinel.core.settings import SettingsStore
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.authenticode import verify_authenticode_file
from sentinel.engine.detection.base import FileContext
from sentinel.engine.detection.onnx_classifier import (
    ONNXPEClassifierDetector,
    extract_pe_features,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import EvidenceStrength
from sentinel.engine.response.disinfection import EICAR_BYTES, compute_pe_checksum
from sentinel.engine.response.remediation import RemediationActionType
from sentinel.engine.scanning.cache import ScanCache
from sentinel.service import SentinelLocalService
from sentinel.service.clamd_compat import ClamdCompatServer
from sentinel.ui.pages.quarantine_page import QuarantinePage
from sentinel.ui.pages.settings_page import SettingsPage


def _make_engine(tmp_path: Path) -> SentinelEngine:
    seed = Path(__file__).resolve().parents[2] / "data" / "signatures.json"
    store = DefinitionStore(
        tmp_path / "defs.db",
        json_seed_path=seed if seed.exists() else None,
    )
    return SentinelEngine(definition_store=store, cache=ScanCache(tmp_path / "cache.db"))


def _build_minimal_benign_pe() -> bytes:
    """Clean unsigned 64-bit PE with standard .text section and no overlays/RWX."""
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    pe = 0x80
    buf[pe : pe + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe + 4, 0x8664, 1, 1700000000, 0, 0, 240, 0x0022)
    opt = pe + 24
    struct.pack_into("<H", buf, opt, 0x020B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)
    struct.pack_into("<I", buf, opt + 60, 0x400)
    struct.pack_into("<I", buf, opt + 108, 16)

    sec0 = opt + 240
    buf[sec0 : sec0 + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec0 + 8, 0x200, 0x1000, 0x200, 0x400)
    struct.pack_into("<I", buf, sec0 + 36, 0x60000020)
    buf[0x400 : 0x420] = b"Hello Sentinel Benign Binary!!\x00\x00"
    return bytes(buf)


def _build_anomalous_packed_pe() -> bytes:
    """Synthesize a 64-bit unsigned PE with RWX .upx0, virtual expansion, and 4 injection APIs."""
    buf = bytearray(4096)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    pe = 0x80
    buf[pe : pe + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, pe + 4, 0x8664, 2, 1700000000, 0, 0, 240, 0x0022)
    opt = pe + 24
    struct.pack_into("<H", buf, opt, 0x020B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)
    struct.pack_into("<I", buf, opt + 60, 0x400)
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<II", buf, opt + 120, 0x2000, 40)

    sec0 = opt + 240
    buf[sec0 : sec0 + 8] = b".upx0\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec0 + 8, 0x2000, 0x1000, 0x400, 0x400)
    struct.pack_into("<I", buf, sec0 + 36, 0xE0000020)  # R|W|X + packer section name
    # High entropy payload in .upx0
    for idx in range(0x400, 0x800):
        buf[idx] = (idx * 73 + (idx >> 2) * 19 + 41) & 0xFF

    sec1 = sec0 + 40
    buf[sec1 : sec1 + 8] = b".idata\x00\x00"
    struct.pack_into("<IIII", buf, sec1 + 8, 0x400, 0x3000, 0x400, 0x800)
    struct.pack_into("<I", buf, sec1 + 36, 0xC0000040)

    # IAT inside .idata (RVA 0x3000 -> raw 0x800)
    struct.pack_into("<IIIII", buf, 0x800, 0x3040, 0, 0, 0x3080, 0x3040)
    buf[0x880 : 0x880 + 13] = b"KERNEL32.dll\x00"
    struct.pack_into("<QQQQQ", buf, 0x840, 0x3100, 0x3120, 0x3140, 0x3160, 0)
    for raw_off, api in (
        (0x900, b"VirtualAllocEx"),
        (0x920, b"WriteProcessMemory"),
        (0x940, b"CreateRemoteThread"),
        (0x960, b"OpenProcess"),
    ):
        struct.pack_into("<H", buf, raw_off, 0)
        buf[raw_off + 2 : raw_off + 2 + len(api) + 1] = api + b"\x00"
    return bytes(buf)


def _attach_valid_wincert(pe_bytes: bytes, pkcs_payload: bytes = b"DER_TEST_BLOB") -> bytes:
    """Attach a properly framed WIN_CERTIFICATE revision=0x0200 type=0x0002 to a PE buffer."""
    buf = bytearray(pe_bytes)
    pe = struct.unpack_from("<I", buf, 0x3C)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", buf, opt)[0]
    sec_dir_off = opt + (144 if magic == 0x20B else 128)
    cert_offset = len(buf)
    dw_len = 8 + len(pkcs_payload)
    cert_blob = struct.pack("<IHH", dw_len, 0x0200, 0x0002) + pkcs_payload
    struct.pack_into("<II", buf, sec_dir_off, cert_offset, len(cert_blob))
    buf.extend(cert_blob)
    return bytes(buf)


def test_backup_first_pe_overlay_cure_checksum_signed_refusal_and_rollback(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    clean_pe = _build_minimal_benign_pe()
    overlay = b"\x00\x00" + EICAR_BYTES + b"_OVERLAY"
    infected_bytes = clean_pe + overlay

    pe_path = tmp_path / "app.exe"
    pe_path.write_bytes(infected_bytes)

    engine = _make_engine(tmp_path)
    try:
        preview = engine.preview_cure(pe_path, vault_dir=vault_dir)
        assert preview is not None
        assert preview.curable is True
        assert preview.plugin_id == "pe_overlay_cure"

        cure_res = engine.cure_file(pe_path, reason="Test PE overlay cure", vault_dir=vault_dir)
        assert cure_res.success is True
        assert cure_res.cured is True
        assert cure_res.plugin_id == "pe_overlay_cure"
        assert cure_res.pre_cure_entry_id is not None
        assert cure_res.bytes_removed == len(overlay)
        assert cure_res.structural_valid is True
        assert cure_res.rescan_clean is True

        cured_bytes = pe_path.read_bytes()
        assert EICAR_BYTES not in cured_bytes
        assert len(cured_bytes) == len(clean_pe)
        e_lfanew = struct.unpack_from("<I", cured_bytes, 0x3C)[0]
        header_cs = struct.unpack_from("<I", cured_bytes, e_lfanew + 24 + 64)[0]
        assert header_cs == compute_pe_checksum(cured_bytes)

        # Rollback restores exact byte-identical pre-cure file from AEAD vault
        restored = engine.rollback_cure(cure_res.pre_cure_entry_id, overwrite=True, vault_dir=vault_dir)
        assert restored == pe_path
        assert pe_path.read_bytes() == infected_bytes

        # Signed Authenticode PE with intact WIN_CERTIFICATE must NEVER be stripped
        signed_with_overlay = _attach_valid_wincert(clean_pe, pkcs_payload=b"SIGN_" + EICAR_BYTES)
        signed_path = tmp_path / "signed_app.exe"
        signed_path.write_bytes(signed_with_overlay)
        assert engine.preview_cure(signed_path, vault_dir=vault_dir) is None
        refused = engine.cure_file(signed_path, vault_dir=vault_dir)
        assert refused.success is False
        assert signed_path.read_bytes() == signed_with_overlay
    finally:
        engine.shutdown()


def test_script_and_zip_cure_including_traversal_and_rescan_rejection(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    engine = _make_engine(tmp_path)
    try:
        # 1. Script prepender cure preserves clean body + removes prepended block
        script_path = tmp_path / "cleanup.ps1"
        script_path.write_bytes(
            b"# BEGIN SENTINEL_TEST_PREPENDER\n" + EICAR_BYTES + b"\n# END SENTINEL_TEST_PREPENDER\nWrite-Output 'ok'\n"
        )
        s_res = engine.cure_file(script_path, vault_dir=vault_dir)
        assert s_res.success is True
        assert s_res.plugin_id == "script_prepender_cure"
        assert script_path.read_bytes().strip() == b"Write-Output 'ok'"

        # Rescan rejection preserves original file intact if another threat remains inside host body
        double_bad = tmp_path / "double_bad.ps1"
        double_orig = (
            b"# BEGIN SENTINEL_TEST_PREPENDER\n# payload\n# END SENTINEL_TEST_PREPENDER\n"
            + EICAR_BYTES
            + b"\n"
        )
        double_bad.write_bytes(double_orig)
        rej = engine.cure_file(double_bad, vault_dir=vault_dir, rescan=True)
        assert rej.success is False
        assert rej.rescan_clean is False
        assert rej.pre_cure_entry_id is not None
        assert double_bad.read_bytes() == double_orig

        # 2. Safe ZIP member unpack/repack removing EICAR member while keeping benign docs
        z_path = tmp_path / "bundle.zip"
        with zipfile.ZipFile(z_path, "w") as zf:
            zf.writestr("readme.txt", b"safe documentation")
            zf.writestr("bad.txt", EICAR_BYTES)
        z_res = engine.cure_file(z_path, vault_dir=vault_dir)
        assert z_res.success is True
        assert z_res.plugin_id == "zip_archive_cure"
        assert z_res.members_removed == ("bad.txt",)
        with zipfile.ZipFile(z_path, "r") as zf:
            assert zf.namelist() == ["readme.txt"]
            assert zf.read("readme.txt") == b"safe documentation"

        # 3. Path traversal member in ZIP must be refused by cure preview/execution
        trav_zip = tmp_path / "traversal.zip"
        with zipfile.ZipFile(trav_zip, "w") as zf:
            zf.writestr("../../evil.txt", EICAR_BYTES)
        assert engine.preview_cure(trav_zip, vault_dir=vault_dir) is None
        trav_res = engine.cure_file(trav_zip, vault_dir=vault_dir)
        assert trav_res.success is False

        # 4. RemediationCoordinator exposes BACKUP_FIRST_DISINFECTION while keeping legacy stub deferred
        coord = engine.create_remediation_coordinator(vault_dir=vault_dir)
        script_path.write_bytes(EICAR_BYTES + b"\nWrite-Output 'clean'\n")
        plan = coord.plan(
            RemediationActionType.BACKUP_FIRST_DISINFECTION,
            script_path,
            authorized=True,
            reason="Verified cure remediation",
        )
        rem_res = coord.execute(plan)
        assert rem_res.success is True
        assert rem_res.plan.reversible is True
        assert rem_res.entry_id is not None
        rb_res = coord.rollback(rem_res, overwrite=True)
        assert rb_res.rolled_back is True
        assert EICAR_BYTES in script_path.read_bytes()
    finally:
        engine.shutdown()


def test_onnx_pe_classifier_and_authenticode_verification(tmp_path: Path, monkeypatch) -> None:
    detector = ONNXPEClassifierDetector(threshold=0.78)
    assert detector.api_version == "2.0.0"
    assert detector.max_evidence_count == 8

    benign = _build_minimal_benign_pe()
    b_path = tmp_path / "benign.exe"
    b_path.write_bytes(benign)
    b_feats = extract_pe_features(benign)
    assert b_feats is not None and len(b_feats) == 16
    b_score, backend = detector.score_features(b_feats)
    assert backend == "calibrated_linear_pe"
    assert b_score < 0.78

    b_ctx = FileContext(
        path=b_path,
        file_type="pe_executable",
        size_bytes=len(benign),
        sha256=hashlib.sha256(benign).hexdigest(),
        header=benign[:256],
        content=benign,
        content_complete=True,
    )
    assert detector.inspect(b_ctx) == []

    packed = _build_anomalous_packed_pe()
    p_path = tmp_path / "packed.exe"
    p_path.write_bytes(packed)
    p_feats = extract_pe_features(packed)
    assert p_feats is not None
    p_score, _ = detector.score_features(p_feats)
    assert p_score >= 0.78

    p_ctx = FileContext(
        path=p_path,
        file_type="pe_executable",
        size_bytes=len(packed),
        sha256=hashlib.sha256(packed).hexdigest(),
        header=packed[:256],
        content=packed,
        content_complete=True,
    )
    hits = detector.inspect(p_ctx)
    assert len(hits) == 1
    assert hits[0].strength == EvidenceStrength.WEAK_CONTEXT

    # Authenticode verification: unsigned vs malformed vs valid WIN_CERTIFICATE framing
    auth_unsigned = verify_authenticode_file(b_path, pe_bytes=benign)
    assert auth_unsigned.signature_present is False
    assert auth_unsigned.trust_status == "unsigned"

    signed_blob = _attach_valid_wincert(benign, pkcs_payload=b"FAKE_DER_CERT")
    s_path = tmp_path / "signed_test.exe"
    s_path.write_bytes(signed_blob)
    auth_signed = verify_authenticode_file(s_path, pe_bytes=signed_blob)
    assert auth_signed.signature_present is True
    assert auth_signed.win_cert_valid is True

    # Simulate Windows WinVerifyTrust call path safely
    import sentinel.engine.detection.authenticode as auth_mod

    monkeypatch.setattr(auth_mod.sys, "platform", "win32")
    monkeypatch.setattr(
        auth_mod,
        "_win32_verify_trust",
        lambda _p: (False, -2146762496, None, "untrusted_0x800B0100"),
    )
    auth_fail = auth_mod.verify_authenticode_file(s_path, pe_bytes=signed_blob)
    assert auth_fail.platform_checked is True
    assert auth_fail.chain_verified is False
    assert auth_fail.trust_status == "untrusted_0x800B0100"


def test_dual_archive_member_scan_cache_hmac_and_clear(tmp_path: Path) -> None:
    cache = ScanCache(tmp_path / "dual_cache.db")
    arch_sha = hashlib.sha256(b"zip container bytes").hexdigest()
    member_payload = b"clean member bytes"
    member_sha = hashlib.sha256(member_payload).hexdigest()
    lookup_kw = {
        "archive_sha256": arch_sha,
        "member_path": "docs/readme.txt",
        "member_size": len(member_payload),
        "member_sha256": member_sha,
        "engine_version": "1.3.3",
        "definition_version": "1.3.4",
        "policy_sig": "standard:yara1",
        "yara_digest": "ydig1",
    }
    assert cache.lookup_archive_member(**lookup_kw) is None
    cache.store_archive_member(**lookup_kw, verdict="clean")
    hit = cache.lookup_archive_member(**lookup_kw)
    assert hit is not None
    assert hit["verdict"] == "clean"
    assert hit["cached"] is True
    assert cache.stats()["archive_member_entries"] == 1

    # Tamper row_hmac in sqlite and confirm rejection + clear
    import sqlite3

    with closing(sqlite3.connect(tmp_path / "dual_cache.db")) as conn:
        conn.execute("UPDATE archive_member_cache SET row_hmac = 'deadbeef'")
        conn.commit()
    assert cache.lookup_archive_member(**lookup_kw) is None
    cache.store_archive_member(**lookup_kw, verdict="clean")
    assert cache.clear() >= 1
    assert cache.member_count() == 0


def test_clamd_compat_loopback_server_protocol_and_safety(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="loopback"):
        ClamdCompatServer(_make_engine(tmp_path), host="0.0.0.0", port=0)

    clean_file = tmp_path / "clean.txt"
    clean_file.write_bytes(b"pure clean file contents")
    eicar_file = tmp_path / "eicar.txt"
    eicar_file.write_bytes(EICAR_BYTES)
    sym_file = tmp_path / "sym_eicar.txt"
    symlink_created = False
    try:
        os.symlink(eicar_file, sym_file)
        symlink_created = True
    except OSError:
        symlink_created = False

    engine = _make_engine(tmp_path)
    srv = ClamdCompatServer(engine, host="127.0.0.1", port=0, max_stream_bytes=4096)
    try:
        srv.start()
        port = srv.bound_port

        def _send(cmd: bytes) -> str:
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.sendall(cmd)
                return s.recv(4096).decode("utf-8", errors="replace").strip()

        assert _send(b"PING\n") == "PONG"
        assert _send(b"VERSION\n").startswith("SentinelCore ")
        assert _send(f"SCAN {clean_file}\n".encode("utf-8")).endswith(": OK")
        assert "FOUND" in _send(f"SCAN {eicar_file}\n".encode("utf-8"))
        if symlink_created:
            assert "ERROR" in _send(f"SCAN {sym_file}\n".encode("utf-8"))

        # INSTREAM clean & EICAR
        clean_payload = b"hello safe instream"
        instream_clean = (
            b"zINSTREAM\x00"
            + struct.pack("!I", len(clean_payload))
            + clean_payload
            + struct.pack("!I", 0)
        )
        assert _send(instream_clean) == "stream: OK"

        instream_bad = (
            b"INSTREAM\n"
            + struct.pack("!I", len(EICAR_BYTES))
            + EICAR_BYTES
            + struct.pack("!I", 0)
        )
        assert "FOUND" in _send(instream_bad)

        # Oversize INSTREAM rejection
        oversize = b"INSTREAM\n" + struct.pack("!I", 8192)
        assert "ERROR" in _send(oversize)
    finally:
        srv.stop()
        engine.shutdown()


def test_rest_cli_settings_ui_and_clean_room_notices(tmp_path: Path, monkeypatch, capsys, qapp) -> None:
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    defs_db = tmp_path / "defs.db"
    cache_db = tmp_path / "cache.db"
    vault_dir = tmp_path / "vault"

    # 1. CLI `sentinel cure` + rollback
    ps_file = tmp_path / "cli_sample.ps1"
    orig_script = EICAR_BYTES + b"\nWrite-Output 'cli clean body'\n"
    ps_file.write_bytes(orig_script)

    rc = cli_main(
        [
            "cure",
            str(ps_file),
            "--definitions-db",
            str(defs_db),
            "--cache-db",
            str(cache_db),
            "--vault-dir",
            str(vault_dir),
            "--json",
        ]
    )
    assert rc == EXIT_CLEAN
    out_cure = json.loads(capsys.readouterr().out)
    assert out_cure["success"] is True
    assert out_cure["cured"] is True
    entry_id = out_cure["pre_cure_entry_id"]
    assert ps_file.read_bytes().strip() == b"Write-Output 'cli clean body'"

    rc_rb = cli_main(
        [
            "cure",
            "--rollback-entry",
            entry_id,
            "--definitions-db",
            str(defs_db),
            "--cache-db",
            str(cache_db),
            "--vault-dir",
            str(vault_dir),
            "--json",
        ]
    )
    assert rc_rb == EXIT_CLEAN
    out_rb = json.loads(capsys.readouterr().out)
    assert out_rb["rolled_back"] is True
    assert ps_file.read_bytes() == orig_script

    rc_err = cli_main(
        [
            "cure",
            str(tmp_path / "missing.exe"),
            "--definitions-db",
            str(defs_db),
            "--cache-db",
            str(cache_db),
            "--vault-dir",
            str(vault_dir),
            "--json",
        ]
    )
    assert rc_err == EXIT_ERROR
    capsys.readouterr()

    # 2. REST POST /api/v1/quarantine/cure + ClamdCompatServer option on SentinelLocalService
    api_script = tmp_path / "api_sample.ps1"
    api_script.write_bytes(orig_script)
    engine = _make_engine(tmp_path)
    try:
        with SentinelLocalService(
            engine=engine,
            vault_dir=vault_dir,
            port=0,
            auth_token="cure-token",
            clamd_port=0,
        ) as svc:
            assert svc.clamd_bound_port is not None and svc.clamd_bound_port > 0
            req = urllib.request.Request(
                f"http://{svc.host}:{svc.port}/api/v1/quarantine/cure",
                data=json.dumps({"target": str(api_script), "rescan": True}).encode("utf-8"),
                headers={
                    "Authorization": "Bearer cure-token",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                assert resp.status == 200
                cure_payload = json.loads(resp.read().decode("utf-8"))
            assert cure_payload["cured"] is True
            assert api_script.read_bytes().strip() == b"Write-Output 'cli clean body'"

            rb_req = urllib.request.Request(
                f"http://{svc.host}:{svc.port}/api/v1/quarantine/cure",
                data=json.dumps(
                    {"rollback_entry_id": cure_payload["pre_cure_entry_id"], "overwrite": True}
                ).encode("utf-8"),
                headers={
                    "Authorization": "Bearer cure-token",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(rb_req, timeout=5.0) as resp:
                assert resp.status == 200
                rb_payload = json.loads(resp.read().decode("utf-8"))
            assert rb_payload["rolled_back"] is True
            assert api_script.read_bytes() == orig_script

            # Symlink rejected cleanly with 400 (skip subcheck on unprivileged Windows hosts)
            sym_target = tmp_path / "sym_api.ps1"
            try:
                os.symlink(api_script, sym_target)
            except OSError:
                sym_target = None
            if sym_target is not None:
                sym_req = urllib.request.Request(
                    f"http://{svc.host}:{svc.port}/api/v1/quarantine/cure",
                    data=json.dumps({"target": str(sym_target)}).encode("utf-8"),
                    headers={
                        "Authorization": "Bearer cure-token",
                        "Content-Type": "application/json",
                    },
                    method="POST",
                )
                with pytest.raises(urllib.error.HTTPError) as exc_info:
                    urllib.request.urlopen(sym_req, timeout=5.0)
                assert exc_info.value.code == 400
    finally:
        engine.shutdown()

    # 3. Settings & Quarantine UI smoke + CapabilityRegistry + Clean-room LICENSE/NOTICE checks
    assert qapp is not None
    monkeypatch.setattr("sentinel.core.settings.config_path", lambda: tmp_path / "settings.json")
    monkeypatch.setattr("sentinel.core.database.database_path", lambda: tmp_path / "ui_smoke.db")
    monkeypatch.setattr("sentinel.core.quarantine.quarantine_dir", lambda: tmp_path / "ui_vault")
    store = SettingsStore()
    db = Database()
    settings_page = None
    q_page = None
    try:
        logger = ActivityLogger(db)
        q_mgr = QuarantineManager(db)
        fake_mw = SimpleNamespace(
            settings=store,
            db=db,
            logger=logger,
            quarantine=q_mgr,
            pages={},
            update_quarantine_badge=lambda: None,
        )
        settings_page = SettingsPage(fake_mw)
        for key in (
            "onnx_ml_enabled",
            "authenticode_strict",
            "clamd_compat_enabled",
            "kernel_enforcement_optin",
        ):
            assert key in settings_page.toggles

        q_page = QuarantinePage(fake_mw)
        btn_texts = {btn.text() for btn in q_page.findChildren(QPushButton)}
        assert "Cure File..." in btn_texts
    finally:
        if settings_page is not None:
            settings_page.close()
            settings_page.deleteLater()
        if q_page is not None:
            q_page.close()
            q_page.deleteLater()
        qapp.processEvents()
        db._conn.close()

    root = Path(__file__).resolve().parents[2]
    notice_txt = (root / "NOTICE").read_text(encoding="utf-8")
    license_txt = (root / "LICENSE").read_text(encoding="utf-8")
    assert "hanul93/kicomav" in notice_txt
    assert "87owo/PYAS" in notice_txt
    assert "MIT License" in notice_txt
    assert "NOTICE" in license_txt

    eng_caps = _make_engine(tmp_path)
    try:
        cap_report = eng_caps.get_capabilities(include_windows_diagnostics=False)
        caps = {c["capability_id"]: c for c in cap_report["capabilities"]}
        assert caps["backup_first_disinfection"]["implemented"] is True
        assert caps["backup_first_disinfection"]["validated"] is True
        assert caps["onnx_pe_classifier"]["implemented"] is True
        assert caps["authenticode_verification"]["implemented"] is True
    finally:
        eng_caps.shutdown()
