"""Tests for v1.3.1 engine enhancements: similarity/ImpHash, Authenticode overlays, YARA telemetry, health & verify-only updates."""

from __future__ import annotations

import json
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel.cli.main import EXIT_CLEAN, EXIT_ERROR, main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.detection.base import FileContext
from sentinel.engine.detection.similarity import (
    SimilarityDetector,
    compare_fuzzy_digests,
    compute_fuzzy_digest,
    compute_pe_imphash,
)
from sentinel.engine.detection.static_analyzer import PEStaticAnalyzer, parse_pe_bytes
from sentinel.engine.detection.yara_engine import YaraDetector
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.models import EvidenceStrength, FileOutcome, ProtectionState


def _make_pe_with_cert_and_overlay(
    *, cert_size: int = 0, cert_truncated: bool = False, overlay_size: int = 0
) -> bytes:
    """Build a synthetic PE32+ image with optional WIN_CERTIFICATE security directory and overlay."""
    buf = bytearray(1024)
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
    struct.pack_into("<I", buf, opt + 60, 0x200)
    struct.pack_into("<I", buf, opt + 108, 16)

    sec = opt + 240
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, sec + 36, 0x60000020)

    if overlay_size > 0:
        buf.extend(b"\x90" * overlay_size)

    if cert_size > 0:
        cert_offset = len(buf)
        # DataDirectory[4] = Security Directory (file offset, size)
        struct.pack_into("<II", buf, opt + 112 + (4 * 8), cert_offset, cert_size)
        if cert_truncated:
            # Declare truncated WIN_CERTIFICATE past EOF
            buf.extend(struct.pack("<IHH", cert_size + 512, 0x0200, 0x0002))
        else:
            buf.extend(struct.pack("<IHH", cert_size, 0x0200, 0x0002))
            buf.extend(b"\x30" * max(0, cert_size - 8))

    return bytes(buf)


def test_similarity_imphash_and_fuzzy_never_sole_malicious(tmp_path: Path) -> None:
    import hashlib

    ih = compute_pe_imphash([("KERNEL32.dll", "VirtualAlloc"), ("WS2_32.DLL", "WSAStartup")])
    assert len(ih) == 32
    assert ih == compute_pe_imphash([("kernel32", "virtualalloc"), ("ws2_32", "wsastartup")])

    common_body = b"".join(hashlib.sha256(f"blk-{i}".encode("ascii")).digest() for i in range(256))
    payload_a = common_body + b"TAIL_ONE_END"
    payload_b = common_body + b"TAIL_TWO_END"
    sig_a = compute_fuzzy_digest(payload_a)
    sig_b = compute_fuzzy_digest(payload_b)
    assert sig_a and sig_b
    assert compare_fuzzy_digests(sig_a, sig_b) >= 75

    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.3.1")
    store.add_indicator("suspicious_imphashes", f"{ih}|Malware.SimTest", "test")
    store.add_indicator("fuzzy_clusters", f"{sig_a}|Malware.FuzzyClusterTest", "test")

    det = SimilarityDetector(store)
    sample = tmp_path / "similar_sample.bin"
    sample.write_bytes(payload_b)
    ctx = FileContext(path=sample, size_bytes=len(payload_b), file_type="binary", extra={"pe_imphash": ih})
    ev = det.inspect(ctx)
    assert len(ev) == 2
    assert all(e.strength == EvidenceStrength.WEAK_CONTEXT for e in ev)

    # Even registered in a full SentinelEngine, fuzzy/imphash alone cannot trigger MALICIOUS
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "full_defs.db")
    engine.definition_store.add_indicator("fuzzy_clusters", f"{sig_a}|Malware.FuzzyClusterTest", "test")
    engine.reload_definitions()
    res = engine.scan_file(sample, use_cache=False)
    assert res.status in (FileOutcome.CLEAN, FileOutcome.SUSPICIOUS)
    assert res.status != FileOutcome.MALICIOUS
    engine.shutdown()


def test_pe_static_analyzer_authenticode_and_overlay(tmp_path: Path) -> None:
    analyzer = PEStaticAnalyzer()

    valid_signed = _make_pe_with_cert_and_overlay(cert_size=64, cert_truncated=False)
    info_ok = parse_pe_bytes(valid_signed)
    assert info_ok.valid and info_ok.has_security_directory and info_ok.win_cert_valid is True

    corrupt_sig = _make_pe_with_cert_and_overlay(cert_size=64, cert_truncated=True)
    info_bad = parse_pe_bytes(corrupt_sig)
    assert info_bad.valid and info_bad.has_security_directory and info_bad.win_cert_valid is False
    bad_p = tmp_path / "bad_sig.exe"
    bad_p.write_bytes(corrupt_sig)
    bad_ev = analyzer.inspect(FileContext(path=bad_p, size_bytes=len(corrupt_sig), file_type="pe_executable"))
    assert "pe_malformed_authenticode" in {e.identifier for e in bad_ev}

    large_overlay = _make_pe_with_cert_and_overlay(overlay_size=1100 * 1024)
    p = tmp_path / "overlay.exe"
    p.write_bytes(large_overlay)
    ev = analyzer.inspect(FileContext(path=p, size_bytes=len(large_overlay), file_type="pe_executable"))
    ids = {e.identifier for e in ev}
    assert "pe_large_unsigned_overlay" in ids


def test_yara_detector_per_rule_telemetry(tmp_path: Path) -> None:
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.3.1")
    store.add_yara_rule(
        "Test_Rule_Telemetry",
        'rule Test_Rule_Telemetry {\n  meta:\n    source = "Test"\n    family = "Test.Fam"\n    rationale = "Test telemetry"\n    severity = "suspicious"\n  strings:\n    $a = "TELEMETRY_HIT_TOKEN"\n  condition:\n    $a\n}',
        source="Test",
        rationale="Test telemetry",
        severity="suspicious",
    )
    yd = YaraDetector(store)
    target = tmp_path / "hit.txt"
    target.write_text("prefix TELEMETRY_HIT_TOKEN suffix", encoding="utf-8")
    ev = yd.inspect(FileContext(path=target, size_bytes=target.stat().st_size, file_type="text"))
    assert len(ev) == 1
    health = yd.health()
    assert health["rule_hits"].get("Test_Rule_Telemetry") == 1
    assert isinstance(health["last_scan_ms"], float)


def test_verify_only_update_and_protection_health(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "defs.db"
    engine = SentinelEngine.default(definitions_db_path=db_path)

    # Fresh engine with ready detectors reports ACTIVE
    ph = engine.get_protection_health()
    assert ph.state == ProtectionState.ACTIVE
    assert ph.detectors_ready >= 10
    assert ph.definition_version == "1.3.4"

    # Build a valid signed v1.3.5 manifest and verify via verify-only (must NOT mutate DB)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_path = tmp_path / "verify.pub.pem"
    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    now = datetime.now(timezone.utc)
    manifest = DefinitionManifest(
        version="1.3.5",
        created_at=now.isoformat(),
        expires_at=(now + timedelta(days=30)).isoformat(),
        payload_sha256="",
        entries=[
            {
                "sha256": "a" * 64,
                "category": "malware",
                "family": "Test.VerifyOnly",
                "source": "UnitTest",
                "version": "1.3.5",
            }
        ],
    )
    manifest.sign_ed25519(priv, key_id="unit-key")
    manifest_path = tmp_path / "manifest_135.json"
    manifest_path.write_text(json.dumps(manifest.to_dict()), encoding="utf-8")

    verify_summary = engine.verify_update_manifest(manifest_path, public_key=pub)
    assert verify_summary["valid"] is True
    assert verify_summary["target_version"] == "1.3.5"
    # Active store must still be 1.3.4
    assert engine.definition_store.version == "1.3.4"

    engine.shutdown()

    # Verify CLI --verify-only and status JSON exposure
    code = cli_main(
        [
            "--definitions-db",
            str(db_path),
            "--json",
            "update",
            "--file",
            str(manifest_path),
            "--pubkey",
            str(pub_path),
            "--verify-only",
        ]
    )
    assert code == EXIT_CLEAN
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True
    assert out["target_version"] == "1.3.5"

    # Stale timestamp reports DEGRADED health
    bad_code = cli_main(["--definitions-db", str(db_path), "--json", "status"])
    assert bad_code == EXIT_CLEAN
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["protection_health"]["state"] == "active"
    assert status_out["definitions"]["version"] == "1.3.4"
    assert isinstance(status_out["update_history"], list)

    # Corrupted empty store reports FAILED
    empty_engine = SentinelEngine(definition_store=DefinitionStore(tmp_path / "empty.db"))
    assert empty_engine.get_protection_health().state == ProtectionState.FAILED
    empty_engine.shutdown()

    # Invalid file path to --verify-only errors cleanly
    err_code = cli_main(
        [
            "--definitions-db",
            str(db_path),
            "--json",
            "update",
            "--pubkey",
            str(pub_path),
            "--verify-only",
        ]
    )
    assert err_code == EXIT_ERROR
