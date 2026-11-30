"""Recoverable, encrypted, state-machine quarantine service for Sentinel Core."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import sys
import threading
import uuid
from contextlib import closing
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentinel.engine.errors import (
    QuarantineCollisionError,
    QuarantineError,
    QuarantineIntegrityError,
)
from sentinel.engine.response.audit import ResponseAuditLog

ENVELOPE_MAGIC = b"SENTQUAR1"
DPAPI_KEY_MAGIC = b"SENTDPAPI1"
MAX_QUARANTINE_READ_BYTES = 512 * 1024 * 1024  # 512 MiB hard guard


class QuarantineState(str, Enum):
    PENDING = "pending"
    STORED = "stored"
    VERIFIED = "verified"
    RESTORE_PENDING = "restore_pending"
    RESTORED = "restored"
    DELETED = "deleted"
    FAILED = "failed"


@dataclass
class QuarantineEntry:
    entry_id: str
    original_path: str
    storage_path: str
    filename: str
    sha256: str
    size_bytes: int
    verdict: str
    reason: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    state: QuarantineState = QuarantineState.PENDING
    encrypted: bool = True
    created_at: str = ""
    updated_at: str = ""
    device_id: Optional[int] = None
    inode: Optional[int] = None
    mtime_ns: Optional[int] = None


def build_windows_vault_sddl(user_sid: Optional[str], *, is_dir: bool = False) -> str:
    """
    Build a protected NTFS SDDL granting full access exclusively to LocalSystem (SY),
    Built-in Administrators (BA), and optionally the owning current user SID.
    """
    if is_dir:
        aces = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        if user_sid:
            aces = f"(A;OICI;FA;;;{user_sid})" + aces
    else:
        aces = "(A;;FA;;;SY)(A;;FA;;;BA)"
        if user_sid:
            aces = f"(A;;FA;;;{user_sid})" + aces
    return f"D:P{aces}"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _get_current_windows_user_sid() -> Optional[str]:  # pragma: no cover - Windows API
    if sys.platform != "win32":
        return None
    kernel32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32

    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        return None
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return None
        buf = (ctypes.c_ubyte * needed.value)()
        if not advapi32.GetTokenInformation(token, 1, buf, needed.value, ctypes.byref(needed)):
            return None
        psid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        sid_str = ctypes.c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(sid_str)):
            return None
        try:
            return str(sid_str.value)
        finally:
            kernel32.LocalFree(sid_str)
    finally:
        kernel32.CloseHandle(token)


def _apply_windows_dacl(path: Path, *, is_dir: bool = False) -> bool:  # pragma: no cover - Windows API
    if sys.platform != "win32":
        return False
    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

    user_sid = _get_current_windows_user_sid()
    sddl = build_windows_vault_sddl(user_sid, is_dir=is_dir)
    p_sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(p_sd), None
    ):
        return False
    try:
        present = wintypes.BOOL(False)
        defaulted = wintypes.BOOL(False)
        p_dacl = ctypes.c_void_p()
        if not advapi32.GetSecurityDescriptorDacl(
            p_sd, ctypes.byref(present), ctypes.byref(p_dacl), ctypes.byref(defaulted)
        ) or not present.value:
            return False
        # SE_FILE_OBJECT = 1, DACL_SECURITY_INFORMATION = 0x4, PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
        rc = advapi32.SetNamedSecurityInfoW(
            str(path),
            1,
            0x00000004 | 0x80000000,
            None,
            None,
            p_dacl,
            None,
        )
        return rc == 0
    finally:
        kernel32.LocalFree(p_sd)


def _dpapi_protect(raw_key: bytes, *, crypt32: Any = None, kernel32: Any = None) -> bytes:
    """Wrap raw vault key bytes using Windows DPAPI (CryptProtectData)."""
    if crypt32 is None:
        if sys.platform != "win32":
            return raw_key
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL

    in_buf = (ctypes.c_ubyte * len(raw_key)).from_buffer_copy(raw_key)
    in_blob = _DATA_BLOB(len(raw_key), in_buf)
    out_blob = _DATA_BLOB()
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "SentinelVaultKey",
        None,
        None,
        None,
        0x1,
        ctypes.byref(out_blob),
    ):
        raise QuarantineError("Windows DPAPI CryptProtectData failed for quarantine vault key.")
    try:
        protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return DPAPI_KEY_MAGIC + protected
    finally:
        if kernel32 is not None:
            kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(stored: bytes, *, crypt32: Any = None, kernel32: Any = None) -> bytes:
    """Unwrap Windows DPAPI-protected vault key bytes."""
    if not stored.startswith(DPAPI_KEY_MAGIC):
        return stored
    payload = stored[len(DPAPI_KEY_MAGIC) :]
    if crypt32 is None:
        if sys.platform != "win32":
            raise QuarantineIntegrityError("DPAPI-protected vault key cannot be opened on non-Windows host.")
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    in_buf = (ctypes.c_ubyte * len(payload)).from_buffer_copy(payload)
    in_blob = _DATA_BLOB(len(payload), in_buf)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0x1,
        ctypes.byref(out_blob),
    ):
        raise QuarantineIntegrityError("Windows DPAPI CryptUnprotectData failed for quarantine vault key.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if kernel32 is not None:
            kernel32.LocalFree(out_blob.pbData)


def _restrict_file_permissions(path: Path, *, is_dir: bool = False) -> None:
    """Apply restrictive ACLs/permissions to vault directory, artifacts, DBs, and keys."""
    try:
        if os.name != "nt":
            os.chmod(path, 0o700 if is_dir else 0o600)
        else:  # pragma: no cover - Windows DACL lockdown
            if not _apply_windows_dacl(path, is_dir=is_dir):
                os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


def _restore_normal_permissions(path: Path) -> None:
    try:
        if os.name != "nt":
            os.chmod(path, 0o644)
    except OSError:
        pass


def _write_restricted_atomic(target: Path, data: bytes) -> None:
    """Create staging file with restrictive mode from birth (zero 0o644 race window) then replace."""
    tmp = target.parent / f".tmp_{target.name}_{uuid.uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    _restrict_file_permissions(tmp)
    os.replace(tmp, target)
    _restrict_file_permissions(target)


class RecoverableQuarantineService:
    """
    Transactional quarantine manager preventing orphaned files, accidental execution,
    silent overwrites on restore, TOCTOU races, and unverified corruption.
    """

    def __init__(
        self,
        vault_dir: Path,
        *,
        db_path: Optional[Path] = None,
        encrypt: bool = True,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        _restrict_file_permissions(self.vault_dir, is_dir=True)
        self.db_path = Path(db_path) if db_path else (self.vault_dir / "quarantine_index.db")
        self.encrypt = encrypt
        self._lock = threading.RLock()
        self.audit = ResponseAuditLog(self.db_path)
        self._key_path = self.vault_dir / ".vault.key"
        self._key = self._load_or_create_key() if encrypt else b""
        self._init_schema()
        _restrict_file_permissions(self.db_path)

    def _load_or_create_key(self) -> bytes:
        if self._key_path.exists():
            if self._key_path.is_symlink():
                raise QuarantineIntegrityError("Refusing symlinked quarantine vault key file.")
            raw = self._key_path.read_bytes()
            if raw.startswith(DPAPI_KEY_MAGIC):
                unwrapped = _dpapi_unprotect(raw)
                if len(unwrapped) == 32:
                    _restrict_file_permissions(self._key_path)
                    return unwrapped
                raise QuarantineIntegrityError("DPAPI-unwrapped vault key has invalid length.")
            if len(raw) == 32:
                # Upgrade plaintext Windows key into DPAPI protection in-place
                if sys.platform == "win32":  # pragma: no cover - Windows upgrade
                    _write_restricted_atomic(self._key_path, _dpapi_protect(raw))
                else:
                    _restrict_file_permissions(self._key_path)
                return raw
            raise QuarantineIntegrityError("Quarantine vault key file is corrupt.")

        key = secrets.token_bytes(32)
        disk_payload = _dpapi_protect(key) if sys.platform == "win32" else key
        _write_restricted_atomic(self._key_path, disk_payload)
        return key

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS quarantine_entries (
                    entry_id TEXT PRIMARY KEY,
                    original_path TEXT NOT NULL,
                    storage_path TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    encrypted INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    device_id INTEGER,
                    inode INTEGER,
                    mtime_ns INTEGER
                )
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(quarantine_entries)").fetchall()
            }
            for col_name, col_type in (
                ("device_id", "INTEGER"),
                ("inode", "INTEGER"),
                ("mtime_ns", "INTEGER"),
            ):
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE quarantine_entries ADD COLUMN {col_name} {col_type}")
            conn.commit()

    def _row_to_entry(self, row: sqlite3.Row) -> QuarantineEntry:
        keys = row.keys()
        return QuarantineEntry(
            entry_id=row["entry_id"],
            original_path=row["original_path"],
            storage_path=row["storage_path"],
            filename=row["filename"],
            sha256=row["sha256"],
            size_bytes=int(row["size_bytes"]),
            verdict=row["verdict"],
            reason=row["reason"],
            evidence=json.loads(row["evidence_json"]),
            state=QuarantineState(row["state"]),
            encrypted=bool(row["encrypted"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            device_id=row["device_id"] if "device_id" in keys else None,
            inode=row["inode"] if "inode" in keys else None,
            mtime_ns=row["mtime_ns"] if "mtime_ns" in keys else None,
        )

    def _assert_inside_vault(self, storage: Path) -> Path:
        if storage.is_symlink():
            raise QuarantineIntegrityError(f"Refusing symlinked quarantine artifact: {storage}")
        vault_root = self.vault_dir.resolve(strict=False)
        resolved = storage.resolve(strict=False)
        try:
            resolved.relative_to(vault_root)
        except ValueError as exc:
            raise QuarantineIntegrityError(
                f"Quarantine artifact path escapes vault directory: {storage}"
            ) from exc
        return resolved

    def _encode_payload(self, plaintext: bytes, sha256_hex: str) -> bytes:
        if not self.encrypt:
            return plaintext
        nonce = secrets.token_bytes(12)
        aes = AESGCM(self._key)
        ciphertext = aes.encrypt(nonce, plaintext, sha256_hex.encode("ascii"))
        return ENVELOPE_MAGIC + nonce + ciphertext

    def _decode_payload(self, stored: bytes, sha256_hex: str, encrypted: bool) -> bytes:
        if not encrypted:
            return stored
        if not stored.startswith(ENVELOPE_MAGIC) or len(stored) < len(ENVELOPE_MAGIC) + 12 + 16:
            raise QuarantineIntegrityError("Corrupt or unrecognized quarantine envelope header.")
        nonce_start = len(ENVELOPE_MAGIC)
        nonce = stored[nonce_start : nonce_start + 12]
        ciphertext = stored[nonce_start + 12 :]
        aes = AESGCM(self._key)
        try:
            return aes.decrypt(nonce, ciphertext, sha256_hex.encode("ascii"))
        except Exception as exc:
            raise QuarantineIntegrityError(
                f"Quarantine payload authentication failed: {exc}"
            ) from exc

    def _set_state(self, entry_id: str, state: QuarantineState) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                "UPDATE quarantine_entries SET state = ?, updated_at = ? WHERE entry_id = ?",
                (state.value, now, entry_id),
            )
            conn.commit()

    def _open_and_snapshot_source(
        self, source: Path
    ) -> tuple[bytes, str, int, os.stat_result]:
        """
        Read source file through a single non-following file descriptor and bind identity
        to st_dev/st_ino/st_size/st_mtime_ns so reads and hashing cannot diverge via TOCTOU.
        """
        if source.is_symlink():
            raise QuarantineError(f"Refusing to quarantine symbolic link: {source}")

        open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(source, open_flags)
        except OSError as exc:
            raise QuarantineError(f"Source file is missing or unsafe to quarantine: {source} ({exc})") from exc

        try:
            st_before = os.fstat(fd)
            if not stat.S_ISREG(st_before.st_mode):
                raise QuarantineError(f"Source path is not a regular file: {source}")
            if st_before.st_size > MAX_QUARANTINE_READ_BYTES:
                raise QuarantineError(f"Source file exceeds maximum quarantine size: {source}")

            hasher = hashlib.sha256()
            chunks: list[bytes] = []
            total = 0
            with os.fdopen(fd, "rb", closefd=False) as handle:
                while True:
                    chunk = handle.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_QUARANTINE_READ_BYTES:
                        raise QuarantineError(f"Source file grew beyond quarantine limit: {source}")
                    hasher.update(chunk)
                    chunks.append(chunk)

            st_after = os.fstat(fd)
            if (
                st_before.st_dev != st_after.st_dev
                or st_before.st_ino != st_after.st_ino
                or st_before.st_size != st_after.st_size
                or st_before.st_mtime_ns != st_after.st_mtime_ns
                or total != st_after.st_size
            ):
                raise QuarantineError(f"Source file mutated while reading into vault: {source}")

            return b"".join(chunks), hasher.hexdigest().lower(), total, st_after
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _verify_and_unlink_source(self, source: Path, captured_stat: os.stat_result) -> None:
        """Re-check path type & inode identity before unlinking so symlink swaps cannot redirect delete."""
        try:
            cur_lstat = os.lstat(source)
        except FileNotFoundError as exc:
            raise QuarantineError(f"Source vanished before quarantine unlink: {source}") from exc
        if stat.S_ISLNK(cur_lstat.st_mode) or not stat.S_ISREG(cur_lstat.st_mode):
            raise QuarantineError(f"Source replaced with symlink or non-regular file before unlink: {source}")
        if (
            cur_lstat.st_dev != captured_stat.st_dev
            or cur_lstat.st_ino != captured_stat.st_ino
            or cur_lstat.st_size != captured_stat.st_size
            or cur_lstat.st_mtime_ns != captured_stat.st_mtime_ns
        ):
            raise QuarantineError(f"Source file identity changed before unlink (TOCTOU abort): {source}")
        os.unlink(source)

    def isolate(
        self,
        file_path: Path | str,
        *,
        verdict: str = "malicious",
        reason: str = "",
        evidence: Optional[list[dict[str, Any]]] = None,
        remove_source: bool = True,
    ) -> QuarantineEntry:
        """
        Safely isolate a file into non-executable encrypted storage with journaled state transitions.
        If DB persistence, identity verification, or staging fails, temporary vault files are rolled back
        so neither source nor vault ends up inconsistent.
        """
        source = Path(file_path)
        raw_bytes, sha256_hex, size_bytes, captured_stat = self._open_and_snapshot_source(source)

        entry_id = str(uuid.uuid4())
        # Opaque non-executable storage name (.quar extension)
        storage_path = self.vault_dir / f"{entry_id}.quar"
        staging_path = self.vault_dir / f"{entry_id}.quar.tmp"
        now = datetime.now(timezone.utc).isoformat()
        evidence_json = json.dumps(evidence or [])

        try:
            encoded = self._encode_payload(raw_bytes, sha256_hex)
            _write_restricted_atomic(staging_path, encoded)

            # Record PENDING state in journal BEFORE removing source
            with self._lock, closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO quarantine_entries (
                        entry_id, original_path, storage_path, filename, sha256, size_bytes,
                        verdict, reason, evidence_json, state, encrypted, created_at, updated_at,
                        device_id, inode, mtime_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        str(source),
                        str(storage_path),
                        source.name,
                        sha256_hex,
                        size_bytes,
                        verdict,
                        reason,
                        evidence_json,
                        QuarantineState.PENDING.value,
                        1 if self.encrypt else 0,
                        now,
                        now,
                        int(captured_stat.st_dev),
                        int(captured_stat.st_ino),
                        int(captured_stat.st_mtime_ns),
                    ),
                )
                conn.commit()

            # Verify staged payload decodes back to exact source SHA-256 before deleting source
            decoded = self._decode_payload(staging_path.read_bytes(), sha256_hex, self.encrypt)
            if hashlib.sha256(decoded).hexdigest().lower() != sha256_hex:
                raise QuarantineIntegrityError("Post-staging hash verification mismatch.")

            os.replace(staging_path, storage_path)
            _restrict_file_permissions(storage_path)
            self._set_state(entry_id, QuarantineState.STORED)

            if remove_source:
                self._verify_and_unlink_source(source, captured_stat)

            self._set_state(entry_id, QuarantineState.VERIFIED)
            self.audit.record(
                action="isolate",
                entry_id=entry_id,
                original_path=str(source),
                sha256=sha256_hex,
                state=QuarantineState.VERIFIED.value,
                success=True,
                details=reason,
            )
            entry = self.get_entry(entry_id)
            if entry is None:  # pragma: no cover
                raise QuarantineError("Entry disappeared immediately after commit.")
            return entry
        except Exception as exc:
            # Clean up partial staging/storage files on failure if source was not unlinked
            for cleanup in (staging_path, storage_path):
                if cleanup.exists() and (not remove_source or source.exists()):
                    try:
                        cleanup.unlink()
                    except OSError:
                        pass
            self._set_state(entry_id, QuarantineState.FAILED)
            try:
                self.audit.record(
                    action="isolate",
                    entry_id=entry_id,
                    original_path=str(source),
                    sha256=sha256_hex,
                    state=QuarantineState.FAILED.value,
                    success=False,
                    details=str(exc),
                )
            except Exception:
                pass
            if isinstance(exc, QuarantineError):
                raise
            raise QuarantineError(f"Failed isolating {source}: {exc}") from exc

    def verify_entry_integrity(self, entry_id: str) -> bool:
        entry = self.get_entry(entry_id)
        if not entry:
            return False
        storage = Path(entry.storage_path)
        try:
            self._assert_inside_vault(storage)
        except QuarantineIntegrityError:
            return False
        if not storage.exists() or not storage.is_file():
            return False
        try:
            decoded = self._decode_payload(storage.read_bytes(), entry.sha256, entry.encrypted)
        except QuarantineIntegrityError:
            return False
        return hashlib.sha256(decoded).hexdigest().lower() == entry.sha256

    def restore(self, entry_id: str, *, overwrite: bool = False) -> Path:
        entry = self.get_entry(entry_id)
        if not entry:
            raise QuarantineError(f"Quarantine entry not found: {entry_id}")
        if entry.state not in (
            QuarantineState.STORED,
            QuarantineState.VERIFIED,
            QuarantineState.RESTORE_PENDING,
        ):
            raise QuarantineError(f"Entry {entry_id} is in non-restorable state: {entry.state.value}")

        storage = Path(entry.storage_path)
        self._assert_inside_vault(storage)
        if not storage.exists() or not storage.is_file():
            raise QuarantineError(f"Quarantined payload missing on disk: {storage}")

        destination = Path(entry.original_path)
        if destination.is_symlink():
            raise QuarantineCollisionError(
                f"Restore destination is a symbolic link and will not be overwritten: {destination}"
            )
        if destination.exists() and not overwrite:
            raise QuarantineCollisionError(
                f"Restore destination already exists: {destination}"
            )

        decoded = self._decode_payload(storage.read_bytes(), entry.sha256, entry.encrypted)
        actual_sha256 = hashlib.sha256(decoded).hexdigest().lower()
        if actual_sha256 != entry.sha256:
            raise QuarantineIntegrityError(
                f"Stored payload SHA-256 mismatch ({actual_sha256} != {entry.sha256})"
            )

        self._set_state(entry_id, QuarantineState.RESTORE_PENDING)
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = destination.parent / f".sentinel_restore_{uuid.uuid4().hex}"
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(tmp_dest, flags, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(decoded)
                handle.flush()
                os.fsync(handle.fileno())
            _restore_normal_permissions(tmp_dest)
            os.replace(tmp_dest, destination)
            self._set_state(entry_id, QuarantineState.RESTORED)
            if storage.exists():
                storage.unlink()
            self.audit.record(
                action="restore",
                entry_id=entry_id,
                original_path=entry.original_path,
                sha256=entry.sha256,
                state=QuarantineState.RESTORED.value,
                success=True,
                details="Integrity verified and restored",
            )
            return destination
        except Exception as exc:
            if tmp_dest.exists():
                try:
                    tmp_dest.unlink()
                except OSError:
                    pass
            if storage.exists():
                self._set_state(entry_id, QuarantineState.VERIFIED)
            raise QuarantineError(f"Failed restoring {entry.filename}: {exc}") from exc

    def delete(self, entry_id: str, *, confirmed: bool = False) -> bool:
        if not confirmed:
            raise QuarantineError("Permanent deletion requires explicit confirmation (confirmed=True).")
        entry = self.get_entry(entry_id)
        if not entry:
            return False
        storage = Path(entry.storage_path)
        self._assert_inside_vault(storage)
        if storage.exists():
            storage.unlink()
        self._set_state(entry_id, QuarantineState.DELETED)
        self.audit.record(
            action="delete",
            entry_id=entry_id,
            original_path=entry.original_path,
            sha256=entry.sha256,
            state=QuarantineState.DELETED.value,
            success=True,
            details="Permanently deleted quarantined payload",
        )
        return True

    def get_entry(self, entry_id: str) -> Optional[QuarantineEntry]:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM quarantine_entries WHERE entry_id = ?", (entry_id,)
            ).fetchone()
        return self._row_to_entry(row) if row else None

    def list_entries(self, *, active_only: bool = True) -> list[QuarantineEntry]:
        query = "SELECT * FROM quarantine_entries"
        if active_only:
            query += " WHERE state IN ('pending', 'stored', 'verified', 'restore_pending')"
        query += " ORDER BY created_at DESC"
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_entry(r) for r in rows]
