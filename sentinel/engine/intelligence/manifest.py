"""Signed threat definition manifest schema and cryptographic verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel.engine.errors import SignatureVerificationError, ValidationError
from sentinel.engine.intelligence.validator import (
    parse_version,
    validate_definition_entry,
    validate_yara_rule,
)


@dataclass
class DefinitionManifest:
    """Versioned threat definition bundle signed against tampering and rollback."""

    version: str
    created_at: str
    expires_at: str
    payload_sha256: str
    entries: list[dict[str, Any]] = field(default_factory=list)
    yara_rules: list[dict[str, Any]] = field(default_factory=list)
    algorithm: str = "ed25519"
    key_id: str = "default"
    signature: str = ""
    revoked_entries: list[str] = field(default_factory=list)
    revoked_rules: list[str] = field(default_factory=list)
    revoked_keys: list[str] = field(default_factory=list)

    def canonical_payload(self) -> bytes:
        body: dict[str, Any] = {
            "version": self.version,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "payload_sha256": self.payload_sha256,
            "entries": self.entries,
            "yara_rules": self.yara_rules,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
        }
        if self.revoked_entries:
            body["revoked_entries"] = list(self.revoked_entries)
        if self.revoked_rules:
            body["revoked_rules"] = list(self.revoked_rules)
        if self.revoked_keys:
            body["revoked_keys"] = list(self.revoked_keys)
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def compute_entries_sha256(self) -> str:
        payload: dict[str, Any] = {
            "entries": self.entries,
            "yara_rules": self.yara_rules,
        }
        if self.revoked_entries:
            payload["revoked_entries"] = list(self.revoked_entries)
        if self.revoked_rules:
            payload["revoked_rules"] = list(self.revoked_rules)
        if self.revoked_keys:
            payload["revoked_keys"] = list(self.revoked_keys)
        raw = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def validate_schema(self, now: Optional[datetime] = None) -> None:
        parse_version(self.version)
        if not self.created_at or not self.expires_at:
            raise ValidationError("Manifest must contain 'created_at' and 'expires_at'.")
        try:
            created_dt = datetime.fromisoformat(self.created_at.replace("Z", "+00:00"))
            expires_dt = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValidationError(f"Invalid manifest timestamp: {exc}") from exc

        if expires_dt <= created_dt:
            raise ValidationError("Manifest 'expires_at' must be after 'created_at'.")

        check_now = now or datetime.now(timezone.utc)
        if check_now > expires_dt:
            raise ValidationError("Definition manifest has expired.")

        if self.payload_sha256 != self.compute_entries_sha256():
            raise ValidationError("Manifest payload SHA-256 mismatch.")

        for entry in self.entries:
            validate_definition_entry(entry)

        for rule in self.yara_rules:
            if not isinstance(rule, dict):
                raise ValidationError("YARA rule entry must be a JSON object.")
            validate_yara_rule(str(rule.get("rule_name", "")), str(rule.get("rule_content", "")))

    def sign_hmac(self, secret: bytes, key_id: str = "hmac-default") -> "DefinitionManifest":
        self.algorithm = "hmac-sha256"
        self.key_id = key_id
        self.payload_sha256 = self.compute_entries_sha256()
        mac = hmac.new(secret, self.canonical_payload(), hashlib.sha256).digest()
        self.signature = base64.b64encode(mac).decode("ascii")
        return self

    def sign_ed25519(
        self, private_key: Ed25519PrivateKey, key_id: str = "ed25519-default"
    ) -> "DefinitionManifest":
        self.algorithm = "ed25519"
        self.key_id = key_id
        self.payload_sha256 = self.compute_entries_sha256()
        sig = private_key.sign(self.canonical_payload())
        self.signature = base64.b64encode(sig).decode("ascii")
        return self

    def verify_signature(
        self,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        hmac_secret: Optional[bytes] = None,
    ) -> None:
        if not self.signature:
            raise SignatureVerificationError("Unsigned definition manifest rejected.")
        try:
            sig_bytes = base64.b64decode(self.signature.encode("ascii"), validate=True)
        except Exception as exc:
            raise SignatureVerificationError(f"Malformed signature encoding: {exc}") from exc

        payload = self.canonical_payload()
        if self.algorithm == "ed25519":
            if public_key is None:
                raise SignatureVerificationError("Ed25519 public key required to verify manifest.")
            try:
                public_key.verify(sig_bytes, payload)
                return
            except InvalidSignature as exc:
                raise SignatureVerificationError("Manifest Ed25519 signature verification failed.") from exc

        if self.algorithm == "hmac-sha256":
            if hmac_secret is None:
                raise SignatureVerificationError("HMAC verification secret required.")
            expected = hmac.new(hmac_secret, payload, hashlib.sha256).digest()
            if not hmac.compare_digest(sig_bytes, expected):
                raise SignatureVerificationError("Manifest HMAC signature verification failed.")
            return

        raise SignatureVerificationError(f"Unsupported manifest signature algorithm: {self.algorithm}")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "version": self.version,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "payload_sha256": self.payload_sha256,
            "entries": self.entries,
            "yara_rules": self.yara_rules,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "signature": self.signature,
        }
        if self.revoked_entries:
            out["revoked_entries"] = list(self.revoked_entries)
        if self.revoked_rules:
            out["revoked_rules"] = list(self.revoked_rules)
        if self.revoked_keys:
            out["revoked_keys"] = list(self.revoked_keys)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DefinitionManifest":
        if not isinstance(data, dict):
            raise ValidationError("Manifest payload must be a JSON object.")
        required = ("version", "created_at", "expires_at", "payload_sha256")
        for key in required:
            if key not in data:
                raise ValidationError(f"Manifest missing required field: {key}")
        return cls(
            version=str(data["version"]),
            created_at=str(data["created_at"]),
            expires_at=str(data["expires_at"]),
            payload_sha256=str(data["payload_sha256"]),
            entries=list(data.get("entries", [])),
            yara_rules=list(data.get("yara_rules", [])),
            algorithm=str(data.get("algorithm", "ed25519")),
            key_id=str(data.get("key_id", "default")),
            signature=str(data.get("signature", "")),
            revoked_entries=[str(x) for x in data.get("revoked_entries", [])],
            revoked_rules=[str(x) for x in data.get("revoked_rules", [])],
            revoked_keys=[str(x) for x in data.get("revoked_keys", [])],
        )
