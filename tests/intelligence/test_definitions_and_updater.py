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
    store = DefinitionStore(tmp_path / "defs.db")
    updater = DefinitionUpdater(store)
    with pytest.raises(Exception):
        updater.validate_remote_url("http://insecure.example.com/manifest.json")
    updater.validate_remote_url("https://updates.example.com/manifest.json")
