"""Phase 3 policy lifecycle, Ed25519 authorization, fail-safe matrix, and platform support matrix.

Strictly independent of PyQt6 and sentinel.ui.

Default operating posture is strictly non-enforcing (``observe`` / ``telemetry_only``).
Enforcement decisions require an explicitly signed, non-expired, non-replayed,
version-compatible policy document targeting a single opt-in capability scope.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel.engine.errors import (
    RollbackProtectionError,
    SignatureVerificationError,
    ValidationError,
)
from sentinel.engine.integrations.windows.protocol import PROTOCOL_VERSION
from sentinel.engine.intelligence.validator import parse_version

POLICY_SCHEMA_VERSION = "3.0.0"

_ALLOWED_POLICY_SCOPES = frozenset(
    {
        "filesystem_create_pilot",
        "filesystem_write_self_defense",
        "registry_self_defense",
        "process_telemetry",
        "network_indicator_bridge",
        "amsi_buffer_inspection",
    }
)


class PolicyActionMode(str, Enum):
    """Explicit separation between observe, alert, and enforce actions (§20.2)."""

    OBSERVE = "observe"
    ALERT = "alert"
    ENFORCE = "enforce"


@dataclass(frozen=True)
class PolicyDocument:
    """Versioned, schema-validated, Ed25519-signed policy document (§20.2)."""

    schema_version: str
    policy_revision: int
    issued_at: str
    expires_at: str
    min_driver_version: str
    min_service_version: str
    protocol_version: int
    capability_scopes: dict[str, str]
    rollback_to_revision: Optional[int] = None
    max_decision_wait_ms: int = 75
    notes: str = ""
    algorithm: str = "ed25519"
    key_id: str = "policy-default"
    signature: str = ""

    def canonical_payload(self) -> bytes:
        body: dict[str, Any] = {
            "schema_version": self.schema_version,
            "policy_revision": self.policy_revision,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "min_driver_version": self.min_driver_version,
            "min_service_version": self.min_service_version,
            "protocol_version": self.protocol_version,
            "capability_scopes": dict(sorted(self.capability_scopes.items())),
            "rollback_to_revision": self.rollback_to_revision,
            "max_decision_wait_ms": self.max_decision_wait_ms,
            "notes": self.notes,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def digest_sha256(self) -> str:
        return hashlib.sha256(self.canonical_payload()).hexdigest()

    def sign_ed25519(
        self, private_key: Ed25519PrivateKey, *, key_id: str = "policy-ed25519"
    ) -> "PolicyDocument":
        unsigned = PolicyDocument(
            schema_version=self.schema_version,
            policy_revision=self.policy_revision,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            min_driver_version=self.min_driver_version,
            min_service_version=self.min_service_version,
            protocol_version=self.protocol_version,
            capability_scopes=dict(self.capability_scopes),
            rollback_to_revision=self.rollback_to_revision,
            max_decision_wait_ms=self.max_decision_wait_ms,
            notes=self.notes,
            algorithm="ed25519",
            key_id=key_id,
            signature="",
        )
        sig = private_key.sign(unsigned.canonical_payload())
        return PolicyDocument(
            schema_version=unsigned.schema_version,
            policy_revision=unsigned.policy_revision,
            issued_at=unsigned.issued_at,
            expires_at=unsigned.expires_at,
            min_driver_version=unsigned.min_driver_version,
            min_service_version=unsigned.min_service_version,
            protocol_version=unsigned.protocol_version,
            capability_scopes=dict(unsigned.capability_scopes),
            rollback_to_revision=unsigned.rollback_to_revision,
            max_decision_wait_ms=unsigned.max_decision_wait_ms,
            notes=unsigned.notes,
            algorithm="ed25519",
            key_id=key_id,
            signature=base64.b64encode(sig).decode("ascii"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "policy_revision": self.policy_revision,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "min_driver_version": self.min_driver_version,
            "min_service_version": self.min_service_version,
            "protocol_version": self.protocol_version,
            "capability_scopes": dict(self.capability_scopes),
            "rollback_to_revision": self.rollback_to_revision,
            "max_decision_wait_ms": self.max_decision_wait_ms,
            "notes": self.notes,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PolicyDocument":
        if not isinstance(data, Mapping):
            raise ValidationError("Policy document must be a JSON object.")
        required = (
            "schema_version",
            "policy_revision",
            "issued_at",
            "expires_at",
            "min_driver_version",
            "min_service_version",
            "protocol_version",
            "capability_scopes",
        )
        for key in required:
            if key not in data:
                raise ValidationError(f"Policy document missing required field: {key}")
        raw_rev = data["policy_revision"]
        raw_proto = data["protocol_version"]
        if isinstance(raw_rev, bool) or not isinstance(raw_rev, int):
            raise ValidationError("policy_revision must be an integer.")
        if isinstance(raw_proto, bool) or not isinstance(raw_proto, int):
            raise ValidationError("protocol_version must be an integer.")
        raw_scopes = data["capability_scopes"]
        if not isinstance(raw_scopes, Mapping):
            raise ValidationError("capability_scopes must be a mapping.")
        rollback_rev = data.get("rollback_to_revision")
        if rollback_rev is not None and (isinstance(rollback_rev, bool) or not isinstance(rollback_rev, int)):
            raise ValidationError("rollback_to_revision must be an integer or null.")
        raw_wait = data.get("max_decision_wait_ms", 75)
        if isinstance(raw_wait, bool) or not isinstance(raw_wait, int):
            raise ValidationError("max_decision_wait_ms must be an integer.")
        return cls(
            schema_version=str(data["schema_version"]),
            policy_revision=raw_rev,
            issued_at=str(data["issued_at"]),
            expires_at=str(data["expires_at"]),
            min_driver_version=str(data["min_driver_version"]),
            min_service_version=str(data["min_service_version"]),
            protocol_version=raw_proto,
            capability_scopes={str(k): str(v) for k, v in raw_scopes.items()},
            rollback_to_revision=rollback_rev,
            max_decision_wait_ms=raw_wait,
            notes=str(data.get("notes", "")),
            algorithm=str(data.get("algorithm", "ed25519")),
            key_id=str(data.get("key_id", "policy-default")),
            signature=str(data.get("signature", "")),
        )


@dataclass(frozen=True)
class PolicyAuditEntry:
    """Hash-chained policy lifecycle audit record."""

    seq: int
    event: str
    policy_revision: int
    previous_revision: int
    outcome: str
    reason: str
    key_id: str
    digest_sha256: str
    recorded_at_utc: str
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_observe_policy(*, revision: int = 1, now: Optional[datetime] = None) -> PolicyDocument:
    """Return the safe default observe-only baseline policy document."""
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    expires = ref.replace(year=ref.year + 1)
    return PolicyDocument(
        schema_version=POLICY_SCHEMA_VERSION,
        policy_revision=revision,
        issued_at=ref.isoformat(),
        expires_at=expires.isoformat(),
        min_driver_version="0.0.0",
        min_service_version="0.0.0",
        protocol_version=PROTOCOL_VERSION,
        capability_scopes={scope: PolicyActionMode.OBSERVE.value for scope in sorted(_ALLOWED_POLICY_SCOPES)},
        rollback_to_revision=None,
        max_decision_wait_ms=75,
        notes="Default observe-only baseline policy; prevention disabled.",
    )


def _parse_iso_utc(raw: str, field_name: str) -> datetime:
    if not raw or not isinstance(raw, str):
        raise ValidationError(f"Policy field {field_name!r} must be an ISO-8601 timestamp.")
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"Invalid ISO-8601 timestamp in {field_name!r}: {exc}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class PolicyLifecycleManager:
    """Validates, stages, atomically activates, audits, rolls back, and emergency-disables signed policy."""

    def __init__(
        self,
        *,
        trusted_keys: Mapping[str, Ed25519PublicKey],
        revoked_key_ids: Optional[Sequence[str]] = None,
        driver_version: str = "0.0.0",
        service_version: str = "0.0.0",
        protocol_version: int = PROTOCOL_VERSION,
        allowed_scopes: Optional[Sequence[str]] = None,
        max_clock_skew_seconds: int = 300,
    ) -> None:
        self._lock = threading.RLock()
        self._trusted_keys: dict[str, Ed25519PublicKey] = dict(trusted_keys)
        self._revoked_key_ids: set[str] = {str(k).strip() for k in (revoked_key_ids or ()) if str(k).strip()}
        self.driver_version = str(driver_version)
        self.service_version = str(service_version)
        self.protocol_version = int(protocol_version)
        self._allowed_scopes = frozenset(allowed_scopes) if allowed_scopes is not None else _ALLOWED_POLICY_SCOPES
        self._max_clock_skew_seconds = max(0, int(max_clock_skew_seconds))

        self._active: PolicyDocument = default_observe_policy(revision=0)
        self._staged: Optional[PolicyDocument] = None
        self._history: list[PolicyDocument] = []
        self._seen_revisions: set[int] = set()
        self._audit: list[PolicyAuditEntry] = []
        self._emergency_disabled = False
        self._last_error: Optional[str] = None

    def _append_audit(
        self,
        *,
        event: str,
        doc: PolicyDocument,
        previous_revision: int,
        outcome: str,
        reason: str,
    ) -> PolicyAuditEntry:
        prev_hash = self._audit[-1].entry_hash if self._audit else ("0" * 64)
        seq = len(self._audit) + 1
        recorded_at = datetime.now(timezone.utc).isoformat()
        digest = doc.digest_sha256()
        canonical = "\x1f".join(
            [
                "policy-audit-v1",
                str(seq),
                prev_hash,
                event,
                str(doc.policy_revision),
                str(previous_revision),
                outcome,
                reason,
                doc.key_id,
                digest,
                recorded_at,
            ]
        )
        entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        entry = PolicyAuditEntry(
            seq=seq,
            event=event,
            policy_revision=doc.policy_revision,
            previous_revision=previous_revision,
            outcome=outcome,
            reason=reason,
            key_id=doc.key_id,
            digest_sha256=digest,
            recorded_at_utc=recorded_at,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._audit.append(entry)
        return entry

    def verify_audit_chain(self) -> tuple[bool, Optional[str]]:
        with self._lock:
            expected_prev = "0" * 64
            for entry in self._audit:
                if entry.prev_hash != expected_prev:
                    return False, f"Policy audit prev_hash mismatch at seq={entry.seq}"
                canonical = "\x1f".join(
                    [
                        "policy-audit-v1",
                        str(entry.seq),
                        entry.prev_hash,
                        entry.event,
                        str(entry.policy_revision),
                        str(entry.previous_revision),
                        entry.outcome,
                        entry.reason,
                        entry.key_id,
                        entry.digest_sha256,
                        entry.recorded_at_utc,
                    ]
                )
                computed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if entry.entry_hash != computed:
                    return False, f"Policy audit entry_hash mismatch at seq={entry.seq}"
                expected_prev = entry.entry_hash
            return True, None

    def _validate_document(
        self,
        doc: PolicyDocument,
        *,
        allow_rollback: bool = False,
        now: Optional[datetime] = None,
    ) -> None:
        if doc.algorithm != "ed25519":
            raise SignatureVerificationError(f"Unsupported policy signature algorithm: {doc.algorithm!r}")
        if not doc.signature:
            raise SignatureVerificationError("Unsigned policy document rejected.")
        if doc.key_id in self._revoked_key_ids:
            raise SignatureVerificationError(f"Policy signing key {doc.key_id!r} has been revoked.")
        pub = self._trusted_keys.get(doc.key_id)
        if pub is None:
            raise SignatureVerificationError(f"Unknown policy signing key_id: {doc.key_id!r}")
        try:
            sig_bytes = base64.b64decode(doc.signature.encode("ascii"), validate=True)
        except Exception as exc:
            raise SignatureVerificationError(f"Malformed policy signature encoding: {exc}") from exc
        try:
            pub.verify(sig_bytes, doc.canonical_payload())
        except InvalidSignature as exc:
            raise SignatureVerificationError("Policy Ed25519 signature verification failed.") from exc

        parse_version(doc.schema_version)
        if doc.schema_version != POLICY_SCHEMA_VERSION:
            raise ValidationError(
                f"Unsupported policy schema_version {doc.schema_version!r}; expected {POLICY_SCHEMA_VERSION!r}."
            )
        if doc.policy_revision < 1:
            raise ValidationError("policy_revision must be >= 1.")
        if doc.protocol_version != self.protocol_version:
            raise ValidationError(
                f"Policy protocol_version {doc.protocol_version} incompatible with runtime {self.protocol_version}."
            )
        if not (10 <= doc.max_decision_wait_ms <= 250):
            raise ValidationError("max_decision_wait_ms must be bounded within [10, 250].")

        if parse_version(self.driver_version) < parse_version(doc.min_driver_version):
            raise ValidationError(
                f"Driver version {self.driver_version} below policy minimum {doc.min_driver_version}."
            )
        if parse_version(self.service_version) < parse_version(doc.min_service_version):
            raise ValidationError(
                f"Service version {self.service_version} below policy minimum {doc.min_service_version}."
            )

        issued_dt = _parse_iso_utc(doc.issued_at, "issued_at")
        expires_dt = _parse_iso_utc(doc.expires_at, "expires_at")
        if expires_dt <= issued_dt:
            raise ValidationError("Policy expires_at must be strictly after issued_at.")
        check_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if check_now >= expires_dt:
            raise ValidationError("Policy document is expired/stale.")
        if (issued_dt - check_now).total_seconds() > self._max_clock_skew_seconds:
            raise ValidationError("Policy issued_at is too far in the future.")

        if not doc.capability_scopes:
            raise ValidationError("Policy document must declare at least one capability scope.")
        for scope, mode in doc.capability_scopes.items():
            if scope not in self._allowed_scopes:
                raise ValidationError(f"Unauthorized or unknown policy scope: {scope!r}")
            try:
                PolicyActionMode(mode)
            except ValueError as exc:
                raise ValidationError(
                    f"Invalid mode {mode!r} for scope {scope!r}; expected observe, alert, or enforce."
                ) from exc

        if not allow_rollback:
            if doc.policy_revision in self._seen_revisions:
                raise RollbackProtectionError(
                    f"Replayed policy revision {doc.policy_revision} rejected."
                )
            if doc.policy_revision < self._active.policy_revision:
                raise RollbackProtectionError(
                    f"Downgrade rejected: revision {doc.policy_revision} < active {self._active.policy_revision}."
                )

    def stage(
        self,
        doc: PolicyDocument | Mapping[str, Any],
        *,
        now: Optional[datetime] = None,
    ) -> PolicyDocument:
        """Parse and validate a signed policy document without changing active state."""
        parsed = doc if isinstance(doc, PolicyDocument) else PolicyDocument.from_dict(doc)
        with self._lock:
            prev = self._active.policy_revision
            try:
                self._validate_document(parsed, allow_rollback=False, now=now)
            except Exception as exc:
                self._last_error = str(exc)
                self._append_audit(
                    event="stage_rejected",
                    doc=parsed,
                    previous_revision=prev,
                    outcome="rejected",
                    reason=str(exc),
                )
                raise
            self._staged = parsed
            self._last_error = None
            self._append_audit(
                event="stage_validated",
                doc=parsed,
                previous_revision=prev,
                outcome="staged",
                reason="Signature, schema, version, freshness, and scope checks passed",
            )
            return parsed

    def activate_staged(self, *, now: Optional[datetime] = None) -> PolicyDocument:
        """Atomically activate the previously staged and validated policy document."""
        with self._lock:
            if self._staged is None:
                raise ValidationError("No staged policy document ready for activation.")
            candidate = self._staged
            prev_doc = self._active
            try:
                self._validate_document(candidate, allow_rollback=False, now=now)
            except Exception as exc:
                self._staged = None
                self._last_error = str(exc)
                self._append_audit(
                    event="activate_rejected",
                    doc=candidate,
                    previous_revision=prev_doc.policy_revision,
                    outcome="rejected",
                    reason=str(exc),
                )
                raise
            if prev_doc.policy_revision > 0:
                self._history.append(prev_doc)
            self._active = candidate
            self._seen_revisions.add(candidate.policy_revision)
            self._staged = None
            self._emergency_disabled = False
            self._last_error = None
            self._append_audit(
                event="activate",
                doc=candidate,
                previous_revision=prev_doc.policy_revision,
                outcome="active",
                reason="Atomically activated signed policy revision",
            )
            return candidate

    def rollback(self, *, now: Optional[datetime] = None) -> PolicyDocument:
        """Revert atomically to the last valid previous signed policy revision (or observe baseline)."""
        with self._lock:
            prev_doc = self._active
            if not self._history:
                baseline = default_observe_policy(revision=prev_doc.policy_revision, now=now)
                self._active = baseline
                self._staged = None
                self._append_audit(
                    event="rollback_baseline",
                    doc=baseline,
                    previous_revision=prev_doc.policy_revision,
                    outcome="active",
                    reason="No prior signed revision available; reverted to observe-only baseline",
                )
                return baseline
            target = self._history.pop()
            self._validate_document(target, allow_rollback=True, now=now)
            self._active = target
            self._staged = None
            self._last_error = None
            self._append_audit(
                event="rollback",
                doc=target,
                previous_revision=prev_doc.policy_revision,
                outcome="active",
                reason=f"Rolled back from revision {prev_doc.policy_revision} to {target.policy_revision}",
            )
            return target

    def engage_emergency_disable(self, reason: str = "operator_emergency_disable") -> PolicyDocument:
        """Immediately force every capability scope to observe-only without blocking."""
        with self._lock:
            prev_doc = self._active
            safe_doc = default_observe_policy(revision=prev_doc.policy_revision)
            self._active = safe_doc
            self._staged = None
            self._emergency_disabled = True
            self._last_error = reason
            self._append_audit(
                event="emergency_disable",
                doc=safe_doc,
                previous_revision=prev_doc.policy_revision,
                outcome="observe_only",
                reason=reason,
            )
            return safe_doc

    def effective_mode(self, scope: str) -> PolicyActionMode:
        """Return effective action mode for a capability scope; defaults safely to OBSERVE."""
        with self._lock:
            if self._emergency_disabled:
                return PolicyActionMode.OBSERVE
            raw = self._active.capability_scopes.get(scope, PolicyActionMode.OBSERVE.value)
            try:
                return PolicyActionMode(raw)
            except ValueError:
                return PolicyActionMode.OBSERVE

    def status(self) -> dict[str, Any]:
        with self._lock:
            chain_ok, chain_err = self.verify_audit_chain()
            return {
                "schema_version": POLICY_SCHEMA_VERSION,
                "active_revision": self._active.policy_revision,
                "staged_revision": self._staged.policy_revision if self._staged else None,
                "history_depth": len(self._history),
                "emergency_disabled": self._emergency_disabled,
                "capability_scopes": dict(self._active.capability_scopes),
                "driver_version": self.driver_version,
                "service_version": self.service_version,
                "protocol_version": self.protocol_version,
                "last_error": self._last_error,
                "audit_entries": len(self._audit),
                "audit_chain_valid": chain_ok,
                "audit_chain_error": chain_err,
            }

    @property
    def audit_log(self) -> tuple[PolicyAuditEntry, ...]:
        with self._lock:
            return tuple(self._audit)


@dataclass(frozen=True)
class FailSafeMatrixRow:
    """Operation-specific fail-safe contract for §20.2 failure modes."""

    scenario: str
    affected_surface: str
    behavior: str
    max_wait_ms: int
    kernel_invariant: str
    health_fault: str
    recovery_trigger: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


FAIL_SAFE_BEHAVIOR_MATRIX: tuple[FailSafeMatrixRow, ...] = (
    FailSafeMatrixRow(
        scenario="service_disconnect",
        affected_surface="minifilter_and_service_ipc",
        behavior="fail_open_audit_only_increment_disconnect_counter",
        max_wait_ms=0,
        kernel_invariant="no_blocking_ipc_wait_in_irp_or_notify_callback",
        health_fault="ipc_disconnected",
        recovery_trigger="service_reconnect_and_policy_resync",
    ),
    FailSafeMatrixRow(
        scenario="stale_policy",
        affected_surface="policy_engine_and_minifilter",
        behavior="reject_expired_policy_revert_to_observe_only",
        max_wait_ms=0,
        kernel_invariant="never_enforce_with_expired_or_unverified_policy",
        health_fault="policy_stale_or_expired",
        recovery_trigger="signed_fresh_policy_activation",
    ),
    FailSafeMatrixRow(
        scenario="cache_miss",
        affected_surface="kernel_verdict_cache",
        behavior="fail_open_enqueue_async_user_mode_inspection",
        max_wait_ms=75,
        kernel_invariant="no_complex_parsing_python_yara_or_network_in_kernel",
        health_fault="none_normal_operation",
        recovery_trigger="async_verdict_update_bound_to_file_identity",
    ),
    FailSafeMatrixRow(
        scenario="cache_expiry",
        affected_surface="kernel_and_scan_cache",
        behavior="evict_entry_treat_as_miss_never_reuse_stale_verdict",
        max_wait_ms=0,
        kernel_invariant="epoch_and_ttl_checked_before_decision_use",
        health_fault="none_normal_operation",
        recovery_trigger="fresh_identity_revalidated_scan",
    ),
    FailSafeMatrixRow(
        scenario="decision_timeout",
        affected_surface="pre_operation_callback",
        behavior="allow_and_log_increment_timeout_fallback_counter",
        max_wait_ms=250,
        kernel_invariant="every_callback_wait_strictly_bounded",
        health_fault="decision_timeout_fallback",
        recovery_trigger="latency_recovery_and_worker_health_check",
    ),
    FailSafeMatrixRow(
        scenario="queue_overflow",
        affected_surface="telemetry_ring_and_realtime_queue",
        behavior="non_blocking_drop_oldest_or_newest_record_drop_counter",
        max_wait_ms=0,
        kernel_invariant="no_spin_wait_or_deadlock_on_full_ring",
        health_fault="event_queue_overflow",
        recovery_trigger="queue_drain_and_reconciliation_sweep",
    ),
    FailSafeMatrixRow(
        scenario="memory_pressure",
        affected_surface="kernel_pool_and_user_mode_workers",
        behavior="bounded_alloc_failure_fail_open_skip_optional_metadata",
        max_wait_ms=0,
        kernel_invariant="zero_unbounded_allocations_under_lock",
        health_fault="memory_pressure_degraded",
        recovery_trigger="memory_relief_and_allocation_success",
    ),
    FailSafeMatrixRow(
        scenario="driver_restart",
        affected_surface="sentinel_minifilter",
        behavior="cold_cache_telemetry_only_epoch_bump_until_handshake",
        max_wait_ms=0,
        kernel_invariant="no_persistent_unenforced_state_assumed_active",
        health_fault="driver_reinitialized",
        recovery_trigger="service_handshake_and_signed_policy_push",
    ),
    FailSafeMatrixRow(
        scenario="malformed_message",
        affected_surface="ipc_protocol_validator",
        behavior="reject_and_log_increment_rejected_counter_keep_active_policy",
        max_wait_ms=0,
        kernel_invariant="strict_length_version_schema_and_signature_bounds",
        health_fault="ipc_malformed_message_rejected",
        recovery_trigger="valid_framed_protocol_v2_traffic",
    ),
    FailSafeMatrixRow(
        scenario="shutdown",
        affected_surface="minifilter_callbacks_and_worker_thread",
        behavior="teardown_flag_bypass_callbacks_signal_stop_join_worker",
        max_wait_ms=250,
        kernel_invariant="all_locks_allocs_name_refs_released_before_unload",
        health_fault="component_stopping",
        recovery_trigger="clean_restart_sequence",
    ),
)


def get_fail_safe_behavior_matrix() -> list[dict[str, Any]]:
    """Return the §20.2 fail-safe behavior matrix as JSON-serializable rows."""
    return [row.to_dict() for row in FAIL_SAFE_BEHAVIOR_MATRIX]


@dataclass(frozen=True)
class PlatformSupportRow:
    """Explicit platform capability scoping (§20.6) avoiding false kernel parity claims."""

    platform: str
    capability_group: str
    status: str  # tested | supported | experimental | unavailable
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SUPPORTED_PLATFORM_MATRIX: tuple[PlatformSupportRow, ...] = (
    PlatformSupportRow(
        platform="linux",
        capability_group="user_mode_scanners_yara_archives_quarantine_updater",
        status="tested",
        notes="Primary CI and local verification platform (Python 3.11).",
    ),
    PlatformSupportRow(
        platform="linux",
        capability_group="user_mode_watched_folder_realtime_monitor",
        status="supported",
        notes="Bounded user-mode filesystem monitor; not system-wide kernel coverage.",
    ),
    PlatformSupportRow(
        platform="linux",
        capability_group="windows_minifilter_wfp_elam_wsc_scm",
        status="unavailable",
        notes="Windows kernel/OS components do not exist on Linux; C11 contracts compile-checked only.",
    ),
    PlatformSupportRow(
        platform="macos",
        capability_group="user_mode_scanners_yara_archives_quarantine_updater",
        status="experimental",
        notes="Pure-Python engine portable; EndpointSecurity/kernel extension not implemented.",
    ),
    PlatformSupportRow(
        platform="macos",
        capability_group="windows_minifilter_wfp_elam_wsc_scm",
        status="unavailable",
        notes="No kernel parity with Windows minifilter/WFP/ELAM on macOS.",
    ),
    PlatformSupportRow(
        platform="windows_10_11_x64",
        capability_group="user_mode_scanners_yara_archives_quarantine_updater",
        status="supported",
        notes="User-mode engine, CLI, REST service, and desktop UI.",
    ),
    PlatformSupportRow(
        platform="windows_10_11_x64",
        capability_group="minifilter_wfp_native_service_prevention_pilot",
        status="experimental",
        notes="Telemetry-only default; WDK build, EV/WHQL signing, Driver Verifier, and VM soak gates pending.",
    ),
    PlatformSupportRow(
        platform="windows_10_11_x64",
        capability_group="wsc_mvi_primary_av_registration",
        status="unavailable",
        notes="Blocked on external Microsoft MVI enrollment and signed primary AV handover.",
    ),
)


def get_supported_platform_matrix() -> list[dict[str, Any]]:
    """Return the §20.6 supported platform & capability scoping matrix."""
    return [row.to_dict() for row in SUPPORTED_PLATFORM_MATRIX]


__all__ = [
    "FAIL_SAFE_BEHAVIOR_MATRIX",
    "POLICY_SCHEMA_VERSION",
    "SUPPORTED_PLATFORM_MATRIX",
    "FailSafeMatrixRow",
    "PlatformSupportRow",
    "PolicyActionMode",
    "PolicyAuditEntry",
    "PolicyDocument",
    "PolicyLifecycleManager",
    "default_observe_policy",
    "get_fail_safe_behavior_matrix",
    "get_supported_platform_matrix",
]
