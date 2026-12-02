"""Structured exceptions for Sentinel Core."""

from __future__ import annotations


class SentinelEngineError(Exception):
    """Base exception for Sentinel Core engine errors."""


class ValidationError(SentinelEngineError):
    """Raised when an input definition, manifest, or request is invalid."""


class DefinitionError(SentinelEngineError):
    """Raised when threat definition storage or compilation fails."""


class ScanCancelledError(SentinelEngineError):
    """Raised internally when a scan is cooperatively cancelled."""


class ArchiveLimitError(SentinelEngineError):
    """Raised when archive scanning exceeds configured resource limits."""


class ArchiveSecurityError(SentinelEngineError):
    """Raised when an archive contains unsafe paths (Zip-Slip) or symlinks."""


class QuarantineError(SentinelEngineError):
    """Base exception for quarantine operations."""


class QuarantineIntegrityError(QuarantineError):
    """Raised when a quarantined payload fails SHA-256 verification or decryption."""


class QuarantineSecurityError(QuarantineError):
    """Raised when vault ACL, ownership, or staging security checks fail closed."""


class QuarantineCollisionError(QuarantineError):
    """Raised when restoring a file would overwrite an existing file at destination."""


class UpdateError(SentinelEngineError):
    """Base exception for definition update operations."""


class SignatureVerificationError(UpdateError):
    """Raised when a definition manifest signature cannot be verified."""


class RollbackProtectionError(UpdateError):
    """Raised when an update attempts to downgrade to an older definition version."""
