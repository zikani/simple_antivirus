"""Recoverable, encrypted, ACL-hardened, integrity-verified quarantine service."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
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
    QuarantineSecurityError,
)
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.scanning.file_identity import normalize_sqlite_int64

ENVELOPE_MAGIC = b"SENTQUAR1"
DPAPI_KEY_MAGIC = b"SENTDPAPI1"
MAX_QUARANTINE_READ_BYTES = 512 * 1024 * 1024  # 512 MiB hard guard

_WIN_SE_FILE_OBJECT = 1
_WIN_OWNER_SECURITY_INFORMATION = 0x00000001
_WIN_DACL_SECURITY_INFORMATION = 0x00000004
_WIN_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_WIN_SE_DACL_PROTECTED = 0x1000
_WIN_ACL_SIZE_INFORMATION = 2
_ALLOWED_SYSTEM_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})  # LocalSystem, Builtin Admins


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
    metadata_hmac: str = ""


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", wintypes.DWORD),
        ("AclBytesInUse", wintypes.DWORD),
        ("AclBytesFree", wintypes.DWORD),
    ]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", wintypes.WORD),
    ]


class _ACCESS_ALLOWED_ACE(ctypes.Structure):
    _fields_ = [
        ("Header", _ACE_HEADER),
        ("Mask", wintypes.DWORD),
        ("SidStart", wintypes.DWORD),
    ]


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


def _sid_pointer_to_string(psid: Any, advapi32: Any, kernel32: Any) -> str:
    if isinstance(psid, str):
        return psid
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    sid_str = ctypes.c_wchar_p()
    if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(sid_str)) or not sid_str.value:
        raise QuarantineSecurityError("Failed converting Windows SID to string during DACL verification.")
    try:
        return str(sid_str.value)
    finally:
        if kernel32 is not None:
            kernel32.LocalFree(sid_str)


def _apply_windows_dacl(
    path: Path,
    *,
    is_dir: bool = False,
    advapi32: Any = None,
    kernel32: Any = None,
    user_sid: Optional[str] = None,
) -> bool:
    if advapi32 is None:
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

    resolved_sid = user_sid if user_sid is not None else _get_current_windows_user_sid()
    if not resolved_sid and sys.platform == "win32":
        raise QuarantineSecurityError("Unable to resolve current Windows user SID for vault ACL.")
    sddl = build_windows_vault_sddl(resolved_sid, is_dir=is_dir)
    p_sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(p_sd), None
    ):
        raise QuarantineSecurityError(f"Failed creating security descriptor from vault SDDL for {path}.")
    try:
        present = wintypes.BOOL(False)
        defaulted = wintypes.BOOL(False)
        p_dacl = ctypes.c_void_p()
        if not advapi32.GetSecurityDescriptorDacl(
            p_sd, ctypes.byref(present), ctypes.byref(p_dacl), ctypes.byref(defaulted)
        ) or not present.value:
            raise QuarantineSecurityError(f"Security descriptor lacks DACL for {path}.")
        rc = advapi32.SetNamedSecurityInfoW(
            str(path),
            _WIN_SE_FILE_OBJECT,
            _WIN_DACL_SECURITY_INFORMATION | _WIN_PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            p_dacl,
            None,
        )
        if rc != 0:
            raise QuarantineSecurityError(
                f"SetNamedSecurityInfoW failed for quarantine path {path} with Win32 error {rc}."
            )
        return True
    finally:
        if kernel32 is not None and p_sd.value:
            kernel32.LocalFree(p_sd)


def _verify_windows_dacl_and_owner(
    path: Path,
    *,
    advapi32: Any = None,
    kernel32: Any = None,
    expected_user_sid: Optional[str] = None,
) -> None:
    """
    Query and verify that a Windows path has a protected DACL, no broad/non-privileged
    principals (Everyone / Authenticated Users / foreign users), and trusted ownership.
    """
    if advapi32 is None:
        if sys.platform != "win32":
            return
        advapi32 = ctypes.windll.advapi32
        kernel32 = ctypes.windll.kernel32

    user_sid = expected_user_sid if expected_user_sid is not None else _get_current_windows_user_sid()
    allowed_sids = set(_ALLOWED_SYSTEM_SIDS)
    if user_sid:
        allowed_sids.add(user_sid)

    p_owner = ctypes.c_void_p()
    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(
        str(path),
        _WIN_SE_FILE_OBJECT,
        _WIN_OWNER_SECURITY_INFORMATION | _WIN_DACL_SECURITY_INFORMATION,
        ctypes.byref(p_owner),
        None,
        ctypes.byref(p_dacl),
        None,
        ctypes.byref(p_sd),
    )
    if rc != 0:
        raise QuarantineSecurityError(
            f"GetNamedSecurityInfoW failed verifying {path} with error {rc}."
        )

    try:
        if not p_owner.value:
            raise QuarantineSecurityError(f"Missing owner SID on quarantine path {path}.")
        owner_sid = _sid_pointer_to_string(p_owner.value, advapi32, kernel32)
        if owner_sid not in allowed_sids:
            raise QuarantineSecurityError(
                f"Untrusted owner SID {owner_sid} on quarantine path {path}."
            )

        control = wintypes.WORD(0)
        revision = wintypes.DWORD(0)
        if not advapi32.GetSecurityDescriptorControl(
            p_sd, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise QuarantineSecurityError(f"GetSecurityDescriptorControl failed for {path}.")
        if not (control.value & _WIN_SE_DACL_PROTECTED):
            raise QuarantineSecurityError(
                f"Quarantine path {path} does not have a protected DACL (inheritance enabled)."
            )
        if not p_dacl.value:
            raise QuarantineSecurityError(f"Quarantine path {path} has NULL (wide-open) DACL.")

        acl_info = _ACL_SIZE_INFORMATION()
        if not advapi32.GetAclInformation(
            p_dacl,
            ctypes.byref(acl_info),
            ctypes.sizeof(acl_info),
            _WIN_ACL_SIZE_INFORMATION,
        ):
            raise QuarantineSecurityError(f"GetAclInformation failed for {path}.")
        if acl_info.AceCount == 0:
            raise QuarantineSecurityError(f"Quarantine path {path} DACL contains zero ACEs.")

        sid_offset = _ACCESS_ALLOWED_ACE.SidStart.offset
        for idx in range(acl_info.AceCount):
            p_ace = ctypes.c_void_p()
            if not advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                raise QuarantineSecurityError(f"GetAce failed at index {idx} for {path}.")
            if isinstance(p_ace.value, str):
                ace_sid = p_ace.value
            else:
                ace_sid = _sid_pointer_to_string(p_ace.value + sid_offset, advapi32, kernel32)
            if ace_sid not in allowed_sids:
                raise QuarantineSecurityError(
                    f"Unauthorized principal SID {ace_sid} present in vault DACL for {path}."
                )
    finally:
        if kernel32 is not None and p_sd.value:
            kernel32.LocalFree(p_sd)


def _verify_path_security(
    path: Path,
    *,
    is_dir: bool = False,
    advapi32: Any = None,
    kernel32: Any = None,
    expected_user_sid: Optional[str] = None,
) -> None:
    """Verify path exists, is non-symlink, matches expected type, owner, and strict ACL/mode."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise QuarantineSecurityError(f"Vault path missing or unreadable ({path}): {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise QuarantineSecurityError(f"Refusing symlinked vault artifact or directory: {path}")
    if is_dir and not stat.S_ISDIR(st.st_mode):
        raise QuarantineSecurityError(f"Expected directory at quarantine vault path: {path}")
    if not is_dir and not stat.S_ISREG(st.st_mode):
        raise QuarantineSecurityError(f"Expected regular file at quarantine artifact path: {path}")

    if os.name != "nt" and advapi32 is None:
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise QuarantineSecurityError(
                f"Quarantine path {path} owned by uid {st.st_uid}, expected {os.geteuid()}."
            )
        mode = stat.S_IMODE(st.st_mode)
        expected_mode = 0o700 if is_dir else 0o600
        if (mode & 0o077) != 0 or mode != expected_mode:
            raise QuarantineSecurityError(
                f"Insecure permissions {oct(mode)} on quarantine path {path} (expected {oct(expected_mode)})."
            )
    else:
        _verify_windows_dacl_and_owner(
            path,
            advapi32=advapi32,
            kernel32=kernel32,
            expected_user_sid=expected_user_sid,
        )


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
        raise QuarantineSecurityError("Windows DPAPI CryptProtectData failed for quarantine vault key.")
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


def _restrict_file_permissions(
    path: Path,
    *,
    is_dir: bool = False,
    advapi32: Any = None,
    kernel32: Any = None,
    user_sid: Optional[str] = None,
) -> None:
    """
    Apply restrictive ACLs/permissions to vault directory, artifacts, DBs, and keys,
    failing closed with QuarantineSecurityError if ACL enforcement or verification fails.
    """
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise QuarantineSecurityError(f"Cannot restrict permissions on missing path {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise QuarantineSecurityError(f"Refusing to chmod/ACL symlinked path: {path}")

    try:
        if os.name != "nt" and advapi32 is None:
            os.chmod(path, 0o700 if is_dir else 0o600)
        else:
            applied = _apply_windows_dacl(
                path,
                is_dir=is_dir,
                advapi32=advapi32,
                kernel32=kernel32,
                user_sid=user_sid,
            )
            if not applied:
                raise QuarantineSecurityError(f"Windows DACL enforcement failed for {path}.")
    except QuarantineSecurityError:
        raise
    except OSError as exc:
        raise QuarantineSecurityError(f"Failed applying restrictive permissions on {path}: {exc}") from exc

    _verify_path_security(
        path,
        is_dir=is_dir,
        advapi32=advapi32,
        kernel32=kernel32,
        expected_user_sid=user_sid,
    )


def _restore_normal_permissions(path: Path) -> None:
    try:
        if os.name != "nt":
            os.chmod(path, 0o644)
    except OSError:
        pass


def _write_restricted_atomic(target: Path, data: bytes) -> None:
    """Create staging file with restrictive mode from birth, verify ACL, write, then replace."""
    tmp = target.parent / f".tmp_{target.name}_{uuid.uuid4().hex}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        # Lock staging artifact permissions before exposing any payload on disk
        with os.fdopen(fd, "wb") as handle:
            _restrict_file_permissions(tmp)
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
    Transactional quarantine manager enforcing fail-closed vault ACLs/ownership,
    AEAD payload encryption, HMAC metadata integrity, and explicit unverified recovery mode.
    """

    def __init__(
        self,
        vault_dir: Path,
        *,
        db_path: Optional[Path] = None,
        encrypt: bool = True,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        if self.vault_dir.is_symlink():
            raise QuarantineSecurityError(
                f"Refusing symlinked quarantine vault directory: {self.vault_dir}"
            )
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        _restrict_file_permissions(self.vault_dir, is_dir=True)

        self.db_path = Path(db_path) if db_path else (self.vault_dir / "quarantine_index.db")
        if self.db_path.is_symlink():
            raise QuarantineSecurityError(f"Refusing symlinked quarantine index database: {self.db_path}")

        self.encrypt = encrypt
        self._lock = threading.RLock()
        self.audit = ResponseAuditLog(self.db_path)
        self._key_path = self.vault_dir / ".vault.key"
        self._hmac_key_path = self.vault_dir / ".vault.hmac.key"
        self._key = self._load_or_create_key(self._key_path) if encrypt else b""
        self._hmac_key = self._load_or_create_key(self._hmac_key_path)
        self._init_schema()
        _restrict_file_permissions(self.db_path)
        self.verify_vault_security()

    def verify_vault_security(self) -> None:
        """Fail closed if vault directory, keys, or DB have weak ACLs, symlinks, or wrong owner."""
        _verify_path_security(self.vault_dir, is_dir=True)
        if self.encrypt:
            _verify_path_security(self._key_path, is_dir=False)
        _verify_path_security(self._hmac_key_path, is_dir=False)
        _verify_path_security(self.db_path, is_dir=False)

    def _load_or_create_key(self, key_path: Path) -> bytes:
        if key_path.exists():
            if key_path.is_symlink():
                raise QuarantineSecurityError(f"Refusing symlinked quarantine vault key file: {key_path}")
            _restrict_file_permissions(key_path, is_dir=False)
            raw = key_path.read_bytes()
            if raw.startswith(DPAPI_KEY_MAGIC):
                unwrapped = _dpapi_unprotect(raw)
                if len(unwrapped) == 32:
                    return unwrapped
                raise QuarantineIntegrityError("DPAPI-unwrapped vault key has invalid length.")
            if len(raw) == 32:
                if sys.platform == "win32":  # pragma: no cover - Windows upgrade
                    _write_restricted_atomic(key_path, _dpapi_protect(raw))
                return raw
            raise QuarantineIntegrityError("Quarantine vault key file is corrupt.")

        key = secrets.token_bytes(32)
        disk_payload = _dpapi_protect(key) if sys.platform == "win32" else key
        _write_restricted_atomic(key_path, disk_payload)
        return key

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if row and str(row[0]).lower() == "wal":
                conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.OperationalError:
            pass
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
                    mtime_ns INTEGER,
                    metadata_hmac TEXT NOT NULL DEFAULT ''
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
                ("metadata_hmac", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE quarantine_entries ADD COLUMN {col_name} {col_type}")
            conn.commit()

    def _compute_metadata_hmac(
        self,
        *,
        entry_id: str,
        original_path: str,
        storage_path: str,
        filename: str,
        sha256: str,
        size_bytes: int,
        verdict: str,
        encrypted: bool,
    ) -> str:
        canonical = "|".join(
            [
                "v1",
                entry_id,
                original_path,
                storage_path,
                filename,
                sha256.lower(),
                str(int(size_bytes)),
                verdict,
                "1" if encrypted else "0",
            ]
        )
        return hmac.new(self._hmac_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _verify_entry_metadata(self, entry: QuarantineEntry) -> None:
        if not entry.metadata_hmac or len(entry.metadata_hmac) != 64:
            raise QuarantineIntegrityError(
                f"Quarantine metadata integrity tag missing for entry {entry.entry_id}."
            )
        if not entry.sha256 or len(entry.sha256) != 64:
            raise QuarantineIntegrityError(
                f"Quarantine entry {entry.entry_id} lacks a valid trusted SHA-256 hash."
            )
        try:
            bytes.fromhex(entry.sha256)
        except ValueError as exc:
            raise QuarantineIntegrityError(
                f"Quarantine entry {entry.entry_id} SHA-256 is malformed."
            ) from exc

        expected = self._compute_metadata_hmac(
            entry_id=entry.entry_id,
            original_path=entry.original_path,
            storage_path=entry.storage_path,
            filename=entry.filename,
            sha256=entry.sha256,
            size_bytes=entry.size_bytes,
            verdict=entry.verdict,
            encrypted=entry.encrypted,
        )
        if not hmac.compare_digest(expected, entry.metadata_hmac.lower()):
            raise QuarantineIntegrityError(
                f"Quarantine metadata HMAC mismatch for entry {entry.entry_id}; metadata may be tampered."
            )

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
            metadata_hmac=row["metadata_hmac"] if "metadata_hmac" in keys else "",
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
        """Safely isolate a file into encrypted storage with strict ACLs & HMAC-signed metadata."""
        self.verify_vault_security()
        source = Path(file_path)
        raw_bytes, sha256_hex, size_bytes, captured_stat = self._open_and_snapshot_source(source)

        entry_id = str(uuid.uuid4())
        storage_path = self.vault_dir / f"{entry_id}.quar"
        staging_path = self.vault_dir / f"{entry_id}.quar.tmp"
        now = datetime.now(timezone.utc).isoformat()
        evidence_json = json.dumps(evidence or [])
        metadata_hmac = self._compute_metadata_hmac(
            entry_id=entry_id,
            original_path=str(source),
            storage_path=str(storage_path),
            filename=source.name,
            sha256=sha256_hex,
            size_bytes=size_bytes,
            verdict=verdict,
            encrypted=self.encrypt,
        )

        try:
            encoded = self._encode_payload(raw_bytes, sha256_hex)
            _write_restricted_atomic(staging_path, encoded)

            with self._lock, closing(self._connect()) as conn:
                conn.execute(
                    """
                    INSERT INTO quarantine_entries (
                        entry_id, original_path, storage_path, filename, sha256, size_bytes,
                        verdict, reason, evidence_json, state, encrypted, created_at, updated_at,
                        device_id, inode, mtime_ns, metadata_hmac
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        str(source),
                        str(storage_path),
                        source.name,
                        sha256_hex,
                        normalize_sqlite_int64(size_bytes),
                        verdict,
                        reason,
                        evidence_json,
                        QuarantineState.PENDING.value,
                        1 if self.encrypt else 0,
                        now,
                        now,
                        normalize_sqlite_int64(captured_stat.st_dev),
                        normalize_sqlite_int64(captured_stat.st_ino),
                        normalize_sqlite_int64(captured_stat.st_mtime_ns),
                        metadata_hmac,
                    ),
                )
                conn.commit()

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
        try:
            self._verify_entry_metadata(entry)
            storage = Path(entry.storage_path)
            self._assert_inside_vault(storage)
        except QuarantineIntegrityError:
            return False
        if not storage.exists() or not storage.is_file():
            return False
        try:
            decoded = self._decode_payload(storage.read_bytes(), entry.sha256, entry.encrypted)
        except QuarantineIntegrityError:
            return False
        return (
            len(decoded) == entry.size_bytes
            and hashlib.sha256(decoded).hexdigest().lower() == entry.sha256
        )

    def is_restore_eligible(self, entry_id: str) -> tuple[bool, str]:
        """Return (eligible, reason) verifying state, vault containment, HMAC metadata, and AEAD/SHA-256."""
        try:
            self.verify_vault_security()
        except QuarantineError as exc:
            return False, f"Vault security check failed: {exc}"
        entry = self.get_entry(entry_id)
        if not entry:
            return False, f"Quarantine entry not found: {entry_id}"
        if entry.state not in (
            QuarantineState.STORED,
            QuarantineState.VERIFIED,
            QuarantineState.RESTORE_PENDING,
        ):
            return False, f"Entry is in non-restorable state: {entry.state.value}"
        try:
            self._verify_entry_metadata(entry)
            storage = Path(entry.storage_path)
            self._assert_inside_vault(storage)
        except QuarantineIntegrityError as exc:
            return False, str(exc)
        if not storage.exists() or not storage.is_file():
            return False, f"Quarantined payload missing on disk: {storage.name}"
        try:
            decoded = self._decode_payload(storage.read_bytes(), entry.sha256, entry.encrypted)
        except QuarantineIntegrityError as exc:
            return False, str(exc)
        if len(decoded) != entry.size_bytes:
            return False, f"Stored payload size mismatch ({len(decoded)} != {entry.size_bytes})"
        if hashlib.sha256(decoded).hexdigest().lower() != entry.sha256:
            return False, "Stored payload SHA-256 mismatch"
        return True, "Metadata HMAC, AEAD tag, and SHA-256 verified; eligible for restore."

    def _write_restored_payload(
        self,
        *,
        entry: QuarantineEntry,
        payload: bytes,
        destination: Path,
        storage: Path,
        overwrite: bool,
        audit_action: str,
        audit_details: str,
    ) -> Path:
        if destination.is_symlink():
            raise QuarantineCollisionError(
                f"Restore destination is a symbolic link and will not be overwritten: {destination}"
            )
        if destination.exists() and not overwrite:
            raise QuarantineCollisionError(f"Restore destination already exists: {destination}")

        prev_state = entry.state
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = destination.parent / f".sentinel_restore_{uuid.uuid4().hex}"
        backup = destination.parent / f".sentinel_restore_backup_{uuid.uuid4().hex}"
        had_destination = destination.exists()
        self._set_state(entry.entry_id, QuarantineState.RESTORE_PENDING)
        installed = False
        backed_up = False
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(tmp_dest, flags, 0o600)
            with os.fdopen(fd, "wb") as handle:
                _restrict_file_permissions(tmp_dest)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            _restore_normal_permissions(tmp_dest)

            # Preserve an overwritten file until the new restore and audit record commit.
            if had_destination:
                os.replace(destination, backup)
                backed_up = True
            os.replace(tmp_dest, destination)
            installed = True
            self._set_state(entry.entry_id, QuarantineState.RESTORED)
            self.audit.record(
                action=audit_action,
                entry_id=entry.entry_id,
                original_path=str(destination),
                sha256=hashlib.sha256(payload).hexdigest().lower(),
                state=QuarantineState.RESTORED.value,
                success=True,
                details=audit_details,
            )
        except Exception as exc:
            if tmp_dest.exists():
                try:
                    tmp_dest.unlink()
                except OSError:
                    pass
            if installed and destination.exists():
                try:
                    destination.unlink()
                except OSError:
                    pass
            if backed_up and backup.exists():
                try:
                    os.replace(backup, destination)
                except OSError:
                    # Keep the backup artifact rather than destroying the user's prior file.
                    pass
            self._set_state(entry.entry_id, prev_state)
            raise QuarantineError(f"Failed restoring {entry.filename}: {exc}") from exc

        if backup.exists():
            try:
                backup.unlink()
            except OSError:
                pass
        # The restored file and durable audit record are authoritative. A failed vault
        # cleanup leaves a recoverable duplicate instead of rolling back user data.
        if storage.exists():
            try:
                storage.unlink()
            except OSError:
                pass
        return destination

    def restore(self, entry_id: str, *, overwrite: bool = False) -> Path:
        """Verify metadata HMAC, vault containment, AEAD tag, size, and SHA-256 before restoring."""
        self.verify_vault_security()
        entry = self.get_entry(entry_id)
        if not entry:
            raise QuarantineError(f"Quarantine entry not found: {entry_id}")
        if entry.state not in (
            QuarantineState.STORED,
            QuarantineState.VERIFIED,
            QuarantineState.RESTORE_PENDING,
        ):
            raise QuarantineError(f"Entry {entry_id} is in non-restorable state: {entry.state.value}")

        self._verify_entry_metadata(entry)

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
            raise QuarantineCollisionError(f"Restore destination already exists: {destination}")

        decoded = self._decode_payload(storage.read_bytes(), entry.sha256, entry.encrypted)
        if len(decoded) != entry.size_bytes:
            raise QuarantineIntegrityError(
                f"Stored payload size mismatch ({len(decoded)} != {entry.size_bytes})"
            )
        actual_sha256 = hashlib.sha256(decoded).hexdigest().lower()
        if actual_sha256 != entry.sha256:
            raise QuarantineIntegrityError(
                f"Stored payload SHA-256 mismatch ({actual_sha256} != {entry.sha256})"
            )

        return self._write_restored_payload(
            entry=entry,
            payload=decoded,
            destination=destination,
            storage=storage,
            overwrite=overwrite,
            audit_action="restore",
            audit_details="Metadata HMAC, AEAD, and SHA-256 verified before restore",
        )

    def restore_unverified(
        self,
        entry_id: str,
        *,
        allow_unverified: bool = False,
        overwrite: bool = False,
        destination_override: Optional[Path] = None,
    ) -> Path:
        """
        Explicit recovery mode for entries lacking valid metadata HMAC or trusted hashes
        (e.g. legacy upgrades or partial metadata corruption). Never invoked by default.
        """
        if not allow_unverified:
            raise QuarantineError(
                "Unverified restore mode requires explicit allow_unverified=True confirmation."
            )
        self.verify_vault_security()
        entry = self.get_entry(entry_id)
        if not entry:
            raise QuarantineError(f"Quarantine entry not found: {entry_id}")
        if entry.state in (QuarantineState.RESTORED, QuarantineState.DELETED):
            raise QuarantineError(f"Entry {entry_id} is already {entry.state.value}.")

        storage = Path(entry.storage_path)
        self._assert_inside_vault(storage)
        if not storage.exists() or not storage.is_file():
            raise QuarantineError(f"Quarantined payload missing on disk: {storage}")

        raw_blob = storage.read_bytes()
        if entry.encrypted:
            payload = self._decode_payload(raw_blob, entry.sha256, True)
        else:
            payload = raw_blob

        destination = Path(destination_override) if destination_override else Path(entry.original_path)
        return self._write_restored_payload(
            entry=entry,
            payload=payload,
            destination=destination,
            storage=storage,
            overwrite=overwrite,
            audit_action="restore_unverified",
            audit_details="Recovered under explicit unverified recovery mode (metadata HMAC bypassed)",
        )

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
