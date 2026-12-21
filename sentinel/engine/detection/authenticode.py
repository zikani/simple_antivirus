"""Windows Authenticode WinVerifyTrust & cross-platform WIN_CERTIFICATE verifier."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from pathlib import Path
import struct
import sys
from typing import Optional


@dataclass(frozen=True)
class AuthenticodeResult:
    signature_present: bool
    win_cert_valid: Optional[bool]
    platform_checked: bool
    chain_verified: Optional[bool]
    trust_status: str
    signer_subject: Optional[str] = None
    status_code: int = 0
    error: Optional[str] = None

    def to_dict(self) -> dict[str, object]:
        return {
            "signature_present": self.signature_present,
            "win_cert_valid": self.win_cert_valid,
            "platform_checked": self.platform_checked,
            "chain_verified": self.chain_verified,
            "trust_status": self.trust_status,
            "signer_subject": self.signer_subject,
            "status_code": self.status_code,
            "error": self.error,
        }


def _extract_pkcs7_blob(data: bytes) -> Optional[bytes]:
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None
    opt_off = pe_off + 24
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    if opt_off + opt_size > len(data) or opt_size < 144:
        return None
    magic = struct.unpack_from("<H", data, opt_off)[0]
    sec_dir_off = opt_off + (144 if magic == 0x20B else 128)
    if sec_dir_off + 8 > len(data):
        return None
    sec_offset, sec_size = struct.unpack_from("<II", data, sec_dir_off)
    if sec_offset == 0 or sec_size < 8 or sec_offset + sec_size > len(data):
        return None
    dw_length, w_rev, w_type = struct.unpack_from("<IHH", data, sec_offset)
    if dw_length < 8 or dw_length > sec_size or w_rev != 0x0200 or w_type != 0x0002:
        return None
    return data[sec_offset + 8 : sec_offset + dw_length]


def _extract_signer_subject_from_pkcs7(blob: bytes) -> Optional[str]:
    if not blob:
        return None
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7

        certs = pkcs7.load_der_pkcs7_certificates(blob)
        if certs:
            return certs[0].subject.rfc4514_string()
    except Exception:
        return None
    return None


def _win32_verify_trust(file_path: Path) -> tuple[Optional[bool], int, Optional[str], str]:
    """Invoke native WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2) on Windows."""
    if sys.platform != "win32":
        return None, 0, None, "non_windows_host"

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_uint32),
            ("Data2", ctypes.c_uint16),
            ("Data3", ctypes.c_uint16),
            ("Data4", ctypes.c_uint8 * 8),
        ]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pcwszFilePath", ctypes.c_wchar_p),
            ("hFile", ctypes.c_void_p),
            ("pgKnownSubject", ctypes.POINTER(GUID)),
        ]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", ctypes.c_uint32),
            ("fdwRevocationChecks", ctypes.c_uint32),
            ("dwUnionChoice", ctypes.c_uint32),
            ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
            ("dwStateAction", ctypes.c_uint32),
            ("hWVTStateData", ctypes.c_void_p),
            ("pwszURLReference", ctypes.c_wchar_p),
            ("dwProvFlags", ctypes.c_uint32),
            ("dwUIContext", ctypes.c_uint32),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    try:
        wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
        win_verify_trust = wintrust.WinVerifyTrust
        win_verify_trust.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(GUID),
            ctypes.POINTER(WINTRUST_DATA),
        ]
        win_verify_trust.restype = ctypes.c_long
    except Exception as exc:
        return None, -1, str(exc), "wintrust_unavailable"

    action_guid = GUID(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_uint8 * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )

    file_info = WINTRUST_FILE_INFO(
        cbStruct=ctypes.sizeof(WINTRUST_FILE_INFO),
        pcwszFilePath=str(file_path),
        hFile=None,
        pgKnownSubject=None,
    )
    wvt = WINTRUST_DATA(
        cbStruct=ctypes.sizeof(WINTRUST_DATA),
        pPolicyCallbackData=None,
        pSIPClientData=None,
        dwUIChoice=2,  # WTD_UI_NONE
        fdwRevocationChecks=0,  # WTD_REVOKE_NONE (local cache / non-blocking)
        dwUnionChoice=1,  # WTD_CHOICE_FILE
        pFile=ctypes.pointer(file_info),
        dwStateAction=1,  # WTD_STATEACTION_VERIFY
        hWVTStateData=None,
        pwszURLReference=None,
        dwProvFlags=0x00001000,  # WTD_CACHE_ONLY_URL_RETRIEVAL
        dwUIContext=0,
        pSignatureSettings=None,
    )

    try:
        rc = int(win_verify_trust(None, ctypes.byref(action_guid), ctypes.byref(wvt)))
        if rc == 0:
            return True, 0, None, "trusted"
        return False, rc, None, f"untrusted_0x{rc & 0xFFFFFFFF:08X}"
    finally:
        wvt.dwStateAction = 2  # WTD_STATEACTION_CLOSE
        try:
            win_verify_trust(None, ctypes.byref(action_guid), ctypes.byref(wvt))
        except Exception:
            pass


def verify_authenticode_file(
    file_path: Optional[Path] = None,
    *,
    pe_bytes: Optional[bytes] = None,
) -> AuthenticodeResult:
    """
    Verify Authenticode presence, WIN_CERTIFICATE framing, PKCS#7 signer subject,
    and Windows WinVerifyTrust chain validation when executing on win32.
    """
    data = pe_bytes
    if data is None and file_path is not None:
        p = Path(file_path)
        if not p.exists() or p.is_symlink() or not p.is_file():
            return AuthenticodeResult(
                signature_present=False,
                win_cert_valid=None,
                platform_checked=False,
                chain_verified=None,
                trust_status="file_unavailable",
            )
        try:
            data = p.read_bytes()
        except OSError as exc:
            return AuthenticodeResult(
                signature_present=False,
                win_cert_valid=None,
                platform_checked=False,
                chain_verified=None,
                trust_status="read_error",
                error=str(exc),
            )

    if not data:
        return AuthenticodeResult(
            signature_present=False,
            win_cert_valid=None,
            platform_checked=False,
            chain_verified=None,
            trust_status="no_bytes",
        )

    blob = _extract_pkcs7_blob(data)
    if blob is None:
        # Check if security directory was declared at all
        if len(data) >= 64 and data.startswith(b"MZ"):
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            if pe_off + 24 < len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
                opt_off = pe_off + 24
                opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
                if opt_size >= 144 and opt_off + opt_size <= len(data):
                    magic = struct.unpack_from("<H", data, opt_off)[0]
                    sec_dir_off = opt_off + (144 if magic == 0x20B else 128)
                    sec_offset, sec_size = struct.unpack_from("<II", data, sec_dir_off)
                    if sec_offset > 0 or sec_size > 0:
                        return AuthenticodeResult(
                            signature_present=True,
                            win_cert_valid=False,
                            platform_checked=sys.platform == "win32",
                            chain_verified=False,
                            trust_status="malformed_win_certificate",
                        )
        return AuthenticodeResult(
            signature_present=False,
            win_cert_valid=None,
            platform_checked=sys.platform == "win32",
            chain_verified=None,
            trust_status="unsigned",
        )

    signer_subject = _extract_signer_subject_from_pkcs7(blob)

    if sys.platform == "win32" and file_path is not None and Path(file_path).exists():
        verified, rc, err, label = _win32_verify_trust(Path(file_path))
        return AuthenticodeResult(
            signature_present=True,
            win_cert_valid=True,
            platform_checked=True,
            chain_verified=verified,
            trust_status=label,
            signer_subject=signer_subject,
            status_code=rc,
            error=err,
        )

    return AuthenticodeResult(
        signature_present=True,
        win_cert_valid=True,
        platform_checked=False,
        chain_verified=None,
        trust_status="pkcs7_parsed_chain_unchecked_non_windows",
        signer_subject=signer_subject,
    )
