"""Workstream B validation tests: lifecycle, key rotation, revocation, expiry, migration, and quality audit."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sentinel.core.signature_db import SignatureDatabase
from sentinel.engine.errors import SignatureVerificationError
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.updater import DefinitionUpdater


def test_key_rotation_and_emergency_key_revocation(tmp_path: Path):
    key_v1 = Ed25519PrivateKey.generate()
    key_v2 = Ed25519PrivateKey.generate()
    trusted = {"key-v1": key_v1.public_key(), "key-v2": key_v2.public_key()}

    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("1.0.0")
    updater = DefinitionUpdater(store, trusted_keys=trusted, backup_dir=tmp_path / "lkg")

    now = datetime.now(timezone.utc)
    d1 = hashlib.sha256(b"payload-key-v1").hexdigest()
    m1 = DefinitionManifest(
        version="1.1.0",
        created_at=(now - timedelta(hours=1)).isoformat(),
        expires_at=(now + timedelta(days=10)).isoformat(),
        payload_sha256="",
        entries=[
            {
                "sha256": d1,
                "category": "trojan",
                "family": "RotTest.A",
                "source": "Feed A",
                "version": "1.1.0",
                "validation_tier": "independently_validated",
            }
        ],
    ).sign_ed25519(key_v1, key_id="key-v1")

    assert updater.apply_manifest(m1).active_version == "1.1.0"
    hit = store.lookup_sha256(d1)
    assert hit is not None
    assert hit.validation_tier == "independently_validated"

    # Rotate to key-v2 AND emergency-revoke key-v1 inside the signed bundle
    d2 = hashlib.sha256(b"payload-key-v2").hexdigest()
    m2 = DefinitionManifest(
        version="1.2.0",
        created_at=(now - timedelta(minutes=30)).isoformat(),
        expires_at=(now + timedelta(days=10)).isoformat(),
        payload_sha256="",
        entries=[
            {
                "sha256": d2,
                "category": "ransomware",
                "family": "RotTest.B",
                "source": "Feed A",
                "version": "1.2.0",
            }
        ],
        revoked_keys=["key-v1"],
    ).sign_ed25519(key_v2, key_id="key-v2")

    assert updater.apply_manifest(m2).active_version == "1.2.0"
    assert store.is_key_revoked("key-v1") is True

    # Even with valid cryptographic signature under old key-v1, updates signed by revoked key are rejected!
    m3_revoked = DefinitionManifest(
        version="1.3.0",
        created_at=now.isoformat(),
        expires_at=(now + timedelta(days=10)).isoformat(),
        payload_sha256="",
    ).sign_ed25519(key_v1, key_id="key-v1")
    with pytest.raises(SignatureVerificationError):
        updater.apply_manifest(m3_revoked)

    # Unknown key_id outside keyring is also rejected
    rogue_key = Ed25519PrivateKey.generate()
    m4_rogue = DefinitionManifest(
        version="1.3.0",
        created_at=now.isoformat(),
        expires_at=(now + timedelta(days=10)).isoformat(),
        payload_sha256="",
    ).sign_ed25519(rogue_key, key_id="rogue-key")
    with pytest.raises(SignatureVerificationError):
        updater.apply_manifest(m4_rogue)


def test_definition_expiry_revocation_and_quality_audit(tmp_path: Path):
    now = datetime.now(timezone.utc)
    store = DefinitionStore(tmp_path / "defs.db")
    store.set_version("2.0.0")

    expired_digest = hashlib.sha256(b"expired-indicator").hexdigest()
    active_digest = hashlib.sha256(b"active-indicator").hexdigest()

    store.add_sha256_definition(
        {
            "sha256": expired_digest,
            "category": "trojan",
            "family": "OldFam",
            "source": "Transient Feed",
            "expires_at": (now - timedelta(days=1)).isoformat(),
        }
    )
    store.add_sha256_definition(
        {
            "sha256": active_digest,
            "category": "trojan",
            "family": "ActiveFam",
            "source": "Verified Lab",
            "validation_tier": "independently_validated",
            "expires_at": (now + timedelta(days=30)).isoformat(),
        }
    )
    store.add_yara_rule(
        "Active_Rule",
        'rule Active_Rule { strings: $a = "ACTIVE_YARA_TOKEN" condition: $a }',
        source="Lab",
        rationale="Active detection test",
    )
    store.add_yara_rule(
        "Expired_Rule",
        'rule Expired_Rule { strings: $a = "EXPIRED_YARA_TOKEN" condition: $a }',
        source="Lab",
        rationale="Expired detection test",
        expires_at=(now - timedelta(hours=2)).isoformat(),
    )

    assert store.lookup_sha256(expired_digest, now=now) is None
    assert store.lookup_sha256(active_digest, now=now) is not None
    yara_names = {r.rule_name for r in store.get_yara_rules(only_enabled=True, now=now)}
    assert "Active_Rule" in yara_names
    assert "Expired_Rule" not in yara_names

    # Explicit revocation immediately suppresses lookups
    assert store.revoke_sha256(active_digest, reason="False positive remediation") is True
    assert store.lookup_sha256(active_digest, now=now) is None

    health = store.health_report(max_age_days=30, now=now)
    assert health["freshness"] == "fresh"

    audit = store.quality_audit(now=now)
    assert audit["total_hashes"] == 2
    assert audit["total_yara_rules"] == 2
    assert audit["expired_count"] == 2
    assert audit["revoked_count"] == 1
    assert audit["by_validation_tier"]["independently_validated"] >= 1


def test_legacy_signature_db_migration_and_compatibility_bridge(tmp_path: Path):
    legacy = SignatureDatabase(tmp_path / "legacy_signatures.db", auto_seed=False)
    sample_sha = hashlib.sha256(b"legacy-custom-sample").hexdigest()
    legacy.add_hash(sample_sha, "custom_trojan")
    legacy.add_known_malware_hash(hashlib.sha256(b"legacy-ransom").hexdigest(), "ransomware")
    legacy.add_yara_rule(
        "Legacy_Local_Rule",
        'rule Legacy_Local_Rule { strings: $a = "LEGACY_TOKEN_99" condition: $a }',
    )
    legacy.add_suspicious_extension(".customext")

    store = DefinitionStore(tmp_path / "core_definitions.db")
    store.set_version("1.5.0")
    stats = legacy.sync_to_definition_store(store)

    assert stats["hashes_imported"] == 2
    assert stats["yara_imported"] == 1
    assert store.lookup_sha256(sample_sha) is not None
    assert ".customext" in store.get_indicators("suspicious_extensions")

    compat = SignatureDatabase.from_definition_store(store, db_path=tmp_path / "compat_sig.db")
    assert compat.version == "1.5.0"
    assert sample_sha in compat.known_malware_hashes.get("custom_trojan", [])
