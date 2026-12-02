"""Tests for signed definition manifests, schema checks, anti-rollback, and LKG recovery."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel.engine.errors import (
    RollbackProtectionError,
    SignatureVerificationError,
    ValidationError,
)
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.updater import DefinitionUpdater


def _make_manifest(version: str = "1.2.0", *, expired: bool = False) -> DefinitionManifest:
    now = datetime.now(timezone.utc)
    expires = (now - timedelta(hours=1)) if expired else (now + timedelta(days=30))
    digest = hashlib.sha256(b"controlled-malware-sample-bytes").hexdigest()
    m = DefinitionManifest(
        version=version,
        created_at=(now - timedelta(hours=2)).isoformat(),
        expires_at=expires.isoformat(),
        payload_sha256="",
        entries=[
            {
                "sha256": digest,
                "category": "trojan",
                "family": "ControlledSample",
                "source": "Sentinel Signed Feed",
                "identifier": "SIGNED-001",
                "version": version,
                "review_status": "verified",
            }
        ],
        yara_rules=[
            {
                "rule_name": "Signed_Sample_Rule",
                "rule_content": 'rule Signed_Sample_Rule { strings: $a = "CONTROLLED_SIGNED_TOKEN" condition: $a }',
                "severity": "malicious",
                "source": "Sentinel Signed Feed",
            }
        ],
    )
    return m


def test_signed_ed25519_manifest_applies_and_updates_store(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.0.0")
    updater = DefinitionUpdater(store, public_key=pub, backup_dir=tmp_path / "lkg")

    manifest = _make_manifest("1.2.0").sign_ed25519(priv)
    result = updater.apply_manifest(manifest)

    assert result.success is True
    assert store.version == "1.2.0"
    assert store.summary()["sha256_count"] == 1
    assert store.summary()["yara_count"] == 1
    assert updater.lkg_path.exists()
    assert len(store.get_update_history()) >= 1


def test_tampered_and_unsigned_manifests_rejected(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    store = DefinitionStore(tmp_path / "defs.db")
    updater = DefinitionUpdater(store, public_key=pub, backup_dir=tmp_path / "lkg")

    unsigned = _make_manifest("1.3.0")
    with pytest.raises(SignatureVerificationError):
        updater.apply_manifest(unsigned)

    tampered = _make_manifest("1.3.0").sign_ed25519(priv)
    tampered.version = "9.9.9"  # Modified after signing
    with pytest.raises(SignatureVerificationError):
        updater.apply_manifest(tampered)

    assert store.version == "1.0.0"


def test_expired_rollback_and_lkg_recovery(tmp_path: Path):
    secret = b"test-hmac-signing-key-32-bytes-long!"
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("2.0.0")
    updater = DefinitionUpdater(store, hmac_secret=secret, backup_dir=tmp_path / "lkg")

    # Apply valid 2.1.0 first to populate LKG backup
    m_ok = _make_manifest("2.1.0").sign_hmac(secret)
    updater.apply_manifest(m_ok)
    assert store.version == "2.1.0"

    # Expired manifest rejected
    m_exp = _make_manifest("2.2.0", expired=True).sign_hmac(secret)
    with pytest.raises(ValidationError):
        updater.apply_manifest(m_exp)

    # Anti-rollback rejects older 1.5.0
    m_old = _make_manifest("1.5.0").sign_hmac(secret)
    with pytest.raises(RollbackProtectionError):
        updater.apply_manifest(m_old)

    # Explicit recovery rollback allowed when authorized
    res = updater.apply_manifest(m_old, allow_rollback=True)
    assert res.active_version == "1.5.0"

    # LKG restore recovers 2.1.0 snapshot stored immediately prior to forced rollback
    assert updater.restore_last_known_good() is True
    assert store.version == "2.1.0"


def test_updater_enforces_https_transport(tmp_path: Path):
    from sentinel.engine.errors import UpdateError

    store = DefinitionStore(tmp_path / "defs.db")
    updater = DefinitionUpdater(store)
    for bad_url in (
        "http://insecure.example.com/manifest.json",
        "https://localhost/manifest.json",
        "https://127.0.0.1/manifest.json",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/manifest.json",
        "https://user:pass@updates.example.com/manifest.json",
    ):
        with pytest.raises(UpdateError):
            updater.validate_remote_url(bad_url)
    assert updater.validate_remote_url("https://updates.example.com/manifest.json").startswith("https://")


def test_fetch_and_apply_https_manifest_and_rejects_unsafe_redirect(tmp_path: Path):
    import json
    from sentinel.engine.errors import UpdateError

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.0.0")
    updater = DefinitionUpdater(store, public_key=pub, backup_dir=tmp_path / "lkg")

    signed_payload = json.dumps(_make_manifest("1.4.0").sign_ed25519(priv).to_dict()).encode("utf-8")

    class _FakeResp:
        def __init__(self, status_code: int, content: bytes = b"", headers: dict | None = None):
            self.status_code = status_code
            self._content = content
            self.headers = headers or {}
            self.closed = False

        def iter_content(self, chunk_size: int = 65536):
            for idx in range(0, len(self._content), chunk_size):
                yield self._content[idx : idx + chunk_size]

        def close(self):
            self.closed = True

    class _OkSession:
        def get(self, url, **kwargs):
            assert kwargs["verify"] is True
            assert kwargs["allow_redirects"] is False
            assert kwargs["timeout"] > 0
            return _FakeResp(200, signed_payload)

    res = updater.fetch_and_apply("https://updates.example.com/manifest.json", session=_OkSession())
    assert res.success is True
    assert res.active_version == "1.4.0"
    assert store.summary()["sha256_count"] == 1

    class _RedirectToHttpSession:
        def get(self, url, **kwargs):
            return _FakeResp(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})

    with pytest.raises(UpdateError):
        updater.fetch_and_apply("https://updates.example.com/redirect", session=_RedirectToHttpSession())

    class _OversizedSession:
        def get(self, url, **kwargs):
            return _FakeResp(200, b"X" * 1024)

    with pytest.raises(UpdateError):
        updater.fetch_manifest("https://updates.example.com/big.json", max_bytes=128, session=_OversizedSession())


def test_definition_store_auto_upgrades_newer_json_baseline(tmp_path: Path):
    import json

    seed_path = tmp_path / "seed.json"
    seed_path.write_text(
        json.dumps(
            {
                "version": "1.0.0",
                "verified_definitions": [],
                "yara_rules": [],
                "suspicious_extensions": [".scr"],
            }
        ),
        encoding="utf-8",
    )
    db_path = tmp_path / "defs.db"
    store = DefinitionStore(db_path, json_seed_path=seed_path)
    assert store.version == "1.0.0"

    # Bump baseline JSON and re-open store -> automatic upgrade
    seed_path.write_text(
        json.dumps(
            {
                "version": "1.1.0",
                "verified_definitions": [],
                "yara_rules": [
                    'rule Upgraded_Test_Rule { meta: severity = "malicious" strings: $a = "UPG_TOK" condition: $a }'
                ],
                "suspicious_extensions": [".scr", ".vbe"],
            }
        ),
        encoding="utf-8",
    )
    upgraded_store = DefinitionStore(db_path, json_seed_path=seed_path)
    assert upgraded_store.version == "1.1.0"
    assert ".vbe" in upgraded_store.get_indicators("suspicious_extensions")
    assert any(r.rule_name == "Upgraded_Test_Rule" for r in upgraded_store.get_yara_rules())
    assert any(h["status"] == "baseline_sync" for h in upgraded_store.get_update_history())


def test_engine_update_from_file_reloads_detectors_and_invalidates_cache(tmp_path: Path):
    import json
    from cryptography.hazmat.primitives import serialization
    from sentinel.engine.api import SentinelEngine
    from sentinel.engine.intelligence.updater import load_ed25519_public_key
    from sentinel.engine.models import FileOutcome
    from sentinel.engine.scanning.cache import ScanCache

    priv = Ed25519PrivateKey.generate()
    pub_pem_path = tmp_path / "pub.pem"
    pub_pem_path.write_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    loaded_pub = load_ed25519_public_key(pub_pem_path)

    target = tmp_path / "sample.txt"
    target.write_text("CONTROLLED_SIGNED_TOKEN")

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    # Before update: clean and cached in ScanCache
    first_res = engine.scan_file(target, use_cache=True)
    assert first_res.status == FileOutcome.CLEAN

    manifest_path = tmp_path / "signed_bundle.json"
    manifest = _make_manifest("2.0.0").sign_ed25519(priv)
    manifest_path.write_text(json.dumps(manifest.to_dict()), encoding="utf-8")

    res = engine.update_definitions_from_file(manifest_path, public_key=loaded_pub)
    assert res.active_version == "2.0.0"

    # After update: cached clean entry invalidated & YaraDetector reloaded -> detected immediately
    second_res = engine.scan_file(target, use_cache=True)
    assert second_res.status == FileOutcome.MALICIOUS
    assert any(e.identifier == "Signed_Sample_Rule" for e in second_res.evidence)


def test_updater_recovers_from_permission_error_during_replace(tmp_path: Path, monkeypatch):
    import os
    from sentinel.engine.intelligence.definitions import DefinitionStore
    from sentinel.engine.intelligence.updater import DefinitionUpdater

    secret = b"test-hmac-secret-permission-retry"
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.0.0")
    updater = DefinitionUpdater(store, hmac_secret=secret, backup_dir=tmp_path / "lkg")

    # Simulate persistent Windows PermissionError on os.replace(staged -> store.db_path)
    # so SQLite online backup fallback cleanly transfers the new definitions DB.
    real_replace = os.replace

    def flaky_replace(src, dst):
        if Path(dst) == store.db_path:
            raise PermissionError("Simulated Windows concurrent reader lock")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky_replace)

    manifest = _make_manifest("3.1.0").sign_hmac(secret)
    res = updater.apply_manifest(manifest)
    assert res.success is True
    assert res.active_version == "3.1.0"
    assert store.version == "3.1.0"
    assert updater.has_last_known_good() is True

    # LKG restore also succeeds when os.replace raises PermissionError on store.db_path
    assert updater.restore_last_known_good() is True
    assert store.version == "1.0.0"


def test_provenance_validation_and_yara_metadata_parsing():
    from sentinel.engine.intelligence.validator import (
        parse_yara_metadata,
        validate_definition_entry,
        validate_yara_rule,
    )

    good_rule = """rule Test_Family_Rule {
    meta:
        source = "Sentinel Test Lab"
        family = "Trojan.TestFamily"
        rationale = "Verifies metadata parsing and provenance gate"
        severity = "malicious"
    strings:
        $a = "SAFE_TEST_SIGNATURE_PATTERN"
    condition:
        $a
}"""
    meta = parse_yara_metadata(good_rule)
    assert meta["family"] == "Trojan.TestFamily"
    assert meta["source"] == "Sentinel Test Lab"
    validate_yara_rule("Test_Family_Rule", good_rule, require_provenance=True)

    missing_rationale = """rule Missing_Rationale {
    meta:
        source = "Sentinel Test Lab"
    strings:
        $a = "SAFE_TEST_SIGNATURE_PATTERN"
    condition:
        $a
}"""
    with pytest.raises(ValidationError):
        validate_yara_rule("Missing_Rationale", missing_rationale, require_provenance=True)

    entry = validate_definition_entry(
        {
            "sha256": hashlib.sha256(b"telemetry-controlled-payload").hexdigest(),
            "category": "trojan",
            "family": "Trojan.TestFamily",
            "source": "Sentinel Lab",
            "confidence": "high",
            "reference": "https://example.invalid/advisory/1",
        }
    )
    assert entry["confidence"] == "high"
    assert entry["family"] == "Trojan.TestFamily"


def test_automated_definition_updater_local_sync_and_lkg_rollback_on_reload_failure(
    tmp_path: Path,
):
    import json
    from sentinel.engine.errors import UpdateError
    from sentinel.engine.intelligence.auto_updater import AutomatedDefinitionUpdater

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.0.0")
    feed_dir = tmp_path / "feed"
    feed_dir.mkdir()

    m1 = _make_manifest("1.2.0").sign_ed25519(priv)
    (feed_dir / "bundle-1.2.0.json").write_text(json.dumps(m1.to_dict()), encoding="utf-8")

    applied_versions: list[str] = []
    auto = AutomatedDefinitionUpdater(
        store,
        public_key=pub,
        local_manifest_dir=feed_dir,
        on_updated=lambda res: applied_versions.append(res.active_version),
        updater=DefinitionUpdater(store, public_key=pub, backup_dir=tmp_path / "lkg"),
    )

    res1 = auto.check_now()
    assert res1 is not None
    assert res1.active_version == "1.2.0"
    assert applied_versions == ["1.2.0"]
    assert auto.get_status().updates_applied == 1

    # Strictly older manifest in feed raises RollbackProtectionError internally -> clean no-op
    (feed_dir / "bundle-1.2.0.json").unlink()
    m_old = _make_manifest("1.1.0").sign_ed25519(priv)
    (feed_dir / "bundle-1.1.0.json").write_text(json.dumps(m_old.to_dict()), encoding="utf-8")
    assert auto.check_now() is None
    assert auto.get_status().consecutive_failures == 0

    # If on_updated reload fails for 1.3.0, auto-updater rolls back cleanly to LKG 1.2.0
    m2 = _make_manifest("1.3.0").sign_ed25519(priv)
    (feed_dir / "bundle-1.3.0.json").write_text(json.dumps(m2.to_dict()), encoding="utf-8")

    def _failing_reload(_res):
        raise RuntimeError("Simulated detector compilation failure")

    auto_fail = AutomatedDefinitionUpdater(
        store,
        public_key=pub,
        local_manifest_dir=feed_dir,
        on_updated=_failing_reload,
        updater=auto.updater,
    )
    with pytest.raises(UpdateError):
        auto_fail.check_now()
    assert store.version == "1.2.0"
    assert auto_fail.get_status().consecutive_failures == 1


def test_classify_evidence_family_prefers_definitive_and_yara_family():
    from sentinel.engine.intelligence.family_classifier import classify_evidence_family
    from sentinel.engine.models import DetectionEvidence, EvidenceStrength

    weak_ev = DetectionEvidence(
        engine="heuristic",
        engine_version="1.0",
        identifier="HEUR_PATH",
        category="heuristic",
        strength=EvidenceStrength.MODERATE,
        description="Suspicious folder",
    )
    yara_ev = DetectionEvidence(
        engine="yara_engine",
        engine_version="1.0",
        identifier="Loader_Process_Hollowing_Chain",
        category="yara_malware",
        strength=EvidenceStrength.STRONG,
        description="YARA rule matched",
        metadata={"family": "Trojan.Loader.ProcessHollowing"},
    )
    hash_ev = DetectionEvidence(
        engine="hash_engine",
        engine_version="1.0",
        identifier="FEED-123",
        category="ransomware",
        strength=EvidenceStrength.DEFINITIVE,
        description="Exact hash match",
        metadata={"family": "Ransom.LockVariant"},
    )

    cls_yara = classify_evidence_family([weak_ev, yara_ev])
    assert cls_yara is not None
    assert cls_yara.family == "Trojan.Loader.ProcessHollowing"
    assert cls_yara.confidence == "high"

    cls_hash = classify_evidence_family([weak_ev, yara_ev, hash_ev])
    assert cls_hash is not None
    assert cls_hash.family == "Ransom.LockVariant"
    assert cls_hash.source_engine == "hash_engine"



