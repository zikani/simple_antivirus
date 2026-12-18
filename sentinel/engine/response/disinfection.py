"""Backup-first clean-room malware cure / disinfection engine (GPL-3.0 + MIT KicomAV patterns)."""

from __future__ import annotations

import hashlib
import os
import struct
import zipfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional
import uuid

from sentinel.engine.detection.static_analyzer import parse_pe_bytes
from sentinel.engine.errors import QuarantineError
from sentinel.engine.response.audit import ResponseAuditLog
from sentinel.engine.response.quarantine import RecoverableQuarantineService

EICAR_BYTES = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
MAX_CURE_FILE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 4096

# Well-known clean-room prepended malicious marker delimiters / test patterns
_SCRIPT_PREPEND_MARKERS = (
    (b"# BEGIN SENTINEL_TEST_PREPENDER", b"# END SENTINEL_TEST_PREPENDER"),
    (b"REM BEGIN SENTINEL_TEST_PREPENDER", b"REM END SENTINEL_TEST_PREPENDER"),
    (b"// BEGIN SENTINEL_TEST_PREPENDER", b"// END SENTINEL_TEST_PREPENDER"),
)


@dataclass(frozen=True)
class CurePreview:
    curable: bool
    plugin_id: str
    target_path: str
    file_kind: str
    description: str
    target_members: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class CureResult:
    success: bool
    cured: bool
    rolled_back: bool
    plugin_id: str
    target_path: str
    pre_cure_entry_id: Optional[str] = None
    pre_sha256: str = ""
    post_sha256: str = ""
    bytes_removed: int = 0
    members_removed: tuple[str, ...] = field(default_factory=tuple)
    structural_valid: bool = False
    rescan_clean: Optional[bool] = None
    message: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "success": self.success,
            "cured": self.cured,
            "rolled_back": self.rolled_back,
            "plugin_id": self.plugin_id,
            "target_path": self.target_path,
            "pre_cure_entry_id": self.pre_cure_entry_id,
            "pre_sha256": self.pre_sha256,
            "post_sha256": self.post_sha256,
            "bytes_removed": self.bytes_removed,
            "members_removed": list(self.members_removed),
            "structural_valid": self.structural_valid,
            "rescan_clean": self.rescan_clean,
            "message": self.message,
        }


def compute_pe_checksum(pe_bytes: bytes) -> Optional[int]:
    """Compute standard Microsoft IMAGEHLP CheckSumMappedFile 32-bit PE checksum."""
    if len(pe_bytes) < 64 or not pe_bytes.startswith(b"MZ"):
        return None
    e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    checksum_offset = e_lfanew + 24 + 64
    if checksum_offset + 4 > len(pe_bytes):
        return None

    padded = pe_bytes + (b"\x00" if len(pe_bytes) % 2 else b"")
    acc = 0
    limit = 1 << 32
    for off in range(0, len(padded), 2):
        if off == checksum_offset or off == checksum_offset + 2:
            continue
        word = struct.unpack_from("<H", padded, off)[0]
        acc += word
        if acc >= limit:
            acc = (acc & 0xFFFFFFFF) + (acc >> 32)
    acc = (acc & 0xFFFF) + (acc >> 16)
    acc = (acc & 0xFFFF) + (acc >> 16)
    return (acc & 0xFFFF) + len(pe_bytes)


def _patch_pe_checksum(pe_bytes: bytes) -> bytes:
    if len(pe_bytes) < 64 or not pe_bytes.startswith(b"MZ"):
        return pe_bytes
    e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    checksum_offset = e_lfanew + 24 + 64
    if checksum_offset + 4 > len(pe_bytes):
        return pe_bytes
    cs = compute_pe_checksum(pe_bytes)
    if cs is None:
        return pe_bytes
    buf = bytearray(pe_bytes)
    struct.pack_into("<I", buf, checksum_offset, cs)
    return bytes(buf)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CurePlugin(ABC):
    """Contract for clean-room format-specific file disinfection transforms."""

    plugin_id: str = "base"

    @abstractmethod
    def preview(
        self,
        target_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> Optional[CurePreview]:
        """Return a CurePreview if this plugin knows how to safely cure target_path."""

    @abstractmethod
    def cure_to_temp(
        self,
        source_path: Path,
        dest_temp_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> tuple[bool, int, tuple[str, ...], str]:
        """Write cured artifact to dest_temp_path. Returns (valid, bytes_removed, members, msg)."""


class PEOverlayCurePlugin(CurePlugin):
    """Clean-room PE trailing malicious overlay stripper + CheckSum updater."""

    plugin_id = "pe_overlay_cure"

    @staticmethod
    def _pe_image_raw_end(data: bytes) -> Optional[int]:
        info = parse_pe_bytes(data)
        if not info.valid:
            return None
        if info.has_security_directory and info.win_cert_valid:
            # Never silently strip signed Authenticode executables.
            return None
        if info.overlay_bytes <= 0 or info.overlay_bytes >= len(data):
            return None
        return len(data) - info.overlay_bytes

    def preview(
        self,
        target_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> Optional[CurePreview]:
        data = target_path.read_bytes()
        if not data.startswith(b"MZ"):
            return None
        raw_end = self._pe_image_raw_end(data)
        if raw_end is None:
            return None
        overlay = data[raw_end:]
        markers = (EICAR_BYTES, *malicious_markers)
        if not any(m and m in overlay for m in markers):
            return None
        return CurePreview(
            curable=True,
            plugin_id=self.plugin_id,
            target_path=str(target_path),
            file_kind="pe_executable",
            description=f"Strip verified {len(overlay)}-byte malicious PE overlay and recompute PE CheckSum.",
        )

    def cure_to_temp(
        self,
        source_path: Path,
        dest_temp_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> tuple[bool, int, tuple[str, ...], str]:
        data = source_path.read_bytes()
        raw_end = self._pe_image_raw_end(data)
        if raw_end is None or raw_end <= 64:
            return False, 0, (), "Target is not an eligible unsigned PE with trailing overlay."
        overlay = data[raw_end:]
        markers = (EICAR_BYTES, *malicious_markers)
        if not any(m and m in overlay for m in markers):
            return False, 0, (), "PE overlay does not match confirmed malicious markers."

        stripped = _patch_pe_checksum(data[:raw_end])
        post_info = parse_pe_bytes(stripped)
        if not post_info.valid or post_info.overlay_bytes != 0:
            return False, 0, (), "Post-cure PE structural validation failed."
        dest_temp_path.write_bytes(stripped)
        return (
            True,
            len(overlay),
            (),
            f"Stripped {len(overlay)}-byte malicious overlay and updated PE CheckSum.",
        )


class ScriptPrependerCurePlugin(CurePlugin):
    """Clean-room script prepender remover (strips verified prepended payload block)."""

    plugin_id = "script_prepender_cure"
    _EXTENSIONS = frozenset({".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".sh"})

    @staticmethod
    def _strip_prepender(
        raw: bytes, malicious_markers: tuple[bytes, ...]
    ) -> Optional[tuple[bytes, int]]:
        for begin_tok, end_tok in _SCRIPT_PREPEND_MARKERS:
            if raw.startswith(begin_tok):
                end_idx = raw.find(end_tok)
                if end_idx != -1:
                    after = end_idx + len(end_tok)
                    while after < len(raw) and raw[after : after + 1] in (b"\r", b"\n"):
                        after += 1
                    remainder = raw[after:]
                    if len(remainder.strip()) >= 4:
                        return remainder, len(raw) - len(remainder)

        for marker in (EICAR_BYTES, *malicious_markers):
            if marker and raw.startswith(marker):
                after = len(marker)
                while after < len(raw) and raw[after : after + 1] in (b"\r", b"\n", b";", b"#"):
                    after += 1
                remainder = raw[after:]
                if len(remainder.strip()) >= 4:
                    return remainder, len(raw) - len(remainder)
        return None

    def preview(
        self,
        target_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> Optional[CurePreview]:
        if target_path.suffix.lower() not in self._EXTENSIONS:
            return None
        raw = target_path.read_bytes()
        res = self._strip_prepender(raw, malicious_markers)
        if res is None:
            return None
        _, removed = res
        return CurePreview(
            curable=True,
            plugin_id=self.plugin_id,
            target_path=str(target_path),
            file_kind="script",
            description=f"Strip {removed}-byte prepended malicious script header while keeping host script intact.",
        )

    def cure_to_temp(
        self,
        source_path: Path,
        dest_temp_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> tuple[bool, int, tuple[str, ...], str]:
        if source_path.suffix.lower() not in self._EXTENSIONS:
            return False, 0, (), "Unsupported script extension for script cure."
        raw = source_path.read_bytes()
        res = self._strip_prepender(raw, malicious_markers)
        if res is None:
            return False, 0, (), "No curable prepended malicious block found."
        cleaned, removed = res
        if b"\x00" in cleaned:
            return False, 0, (), "Post-cure script contains unexpected null bytes."
        dest_temp_path.write_bytes(cleaned)
        return True, removed, (), f"Removed {removed}-byte malicious script prepender."


class ZipArchiveMemberCurePlugin(CurePlugin):
    """
    MIT-KicomAV-inspired safe archive unpack/repack cure plugin removing infected
    members while enforcing strict zip-bomb and path-traversal budgets.
    """

    plugin_id = "zip_archive_cure"

    @staticmethod
    def _is_safe_member_name(name: str) -> bool:
        norm = name.replace("\\", "/")
        if not norm or norm.startswith("/") or ":" in norm:
            return False
        return ".." not in norm.split("/")

    @staticmethod
    def _find_infected_members(
        zf: zipfile.ZipFile,
        *,
        target_member: Optional[str],
        malicious_markers: tuple[bytes, ...],
    ) -> tuple[list[str], str]:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            return [], "Archive exceeds maximum entry budget for safe cure."
        total_uncompressed = sum(max(0, info.file_size) for info in infos)
        if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
            return [], "Archive exceeds uncompressed byte budget for safe cure."

        markers = (EICAR_BYTES, *malicious_markers)
        infected: list[str] = []
        for info in infos:
            if not ZipArchiveMemberCurePlugin._is_safe_member_name(info.filename):
                return [], f"Unsafe archive member path rejected: {info.filename!r}"
            if info.is_dir():
                continue
            if target_member and info.filename == target_member:
                infected.append(info.filename)
                continue
            member_bytes = zf.read(info.filename)
            if any(m and m in member_bytes for m in markers):
                infected.append(info.filename)
        return infected, ""

    def preview(
        self,
        target_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> Optional[CurePreview]:
        if not zipfile.is_zipfile(target_path):
            return None
        try:
            with zipfile.ZipFile(target_path, "r") as zf:
                infected, err = self._find_infected_members(
                    zf, target_member=target_member, malicious_markers=malicious_markers
                )
        except Exception:
            return None
        if err or not infected:
            return None
        return CurePreview(
            curable=True,
            plugin_id=self.plugin_id,
            target_path=str(target_path),
            file_kind="zip_archive",
            description=f"Remove {len(infected)} infected member(s) and rebuild clean ZIP safely.",
            target_members=tuple(infected),
        )

    def cure_to_temp(
        self,
        source_path: Path,
        dest_temp_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> tuple[bool, int, tuple[str, ...], str]:
        if not zipfile.is_zipfile(source_path):
            return False, 0, (), "Target is not a valid ZIP archive."
        bytes_removed = 0
        try:
            with zipfile.ZipFile(source_path, "r") as zin:
                infected, err = self._find_infected_members(
                    zin, target_member=target_member, malicious_markers=malicious_markers
                )
                if err:
                    return False, 0, (), err
                if not infected:
                    return False, 0, (), "No infected archive members matched for cure."
                infected_set = set(infected)
                with zipfile.ZipFile(dest_temp_path, "w") as zout:
                    for info in zin.infolist():
                        if info.filename in infected_set:
                            bytes_removed += max(0, info.file_size)
                            continue
                        payload = b"" if info.is_dir() else zin.read(info.filename)
                        out_info = zipfile.ZipInfo(
                            filename=info.filename, date_time=info.date_time
                        )
                        out_info.compress_type = info.compress_type
                        out_info.external_attr = info.external_attr
                        zout.writestr(out_info, payload)
            with zipfile.ZipFile(dest_temp_path, "r") as zverify:
                if zverify.testzip() is not None:
                    return False, 0, (), "Post-cure ZIP CRC integrity check failed."
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            return False, 0, (), f"Archive cure failed: {exc}"
        return (
            True,
            bytes_removed,
            tuple(infected),
            f"Removed {len(infected)} infected archive member(s) and validated rebuilt ZIP.",
        )


class DisinfectionEngine:
    """Transactional, vault-backed malware disinfection coordinator."""

    def __init__(
        self,
        quarantine_service: RecoverableQuarantineService,
        audit_log: Optional[ResponseAuditLog] = None,
        plugins: Optional[list[CurePlugin]] = None,
    ) -> None:
        self.quarantine_service = quarantine_service
        self.audit_log = audit_log
        self.plugins: list[CurePlugin] = plugins or [
            ZipArchiveMemberCurePlugin(),
            PEOverlayCurePlugin(),
            ScriptPrependerCurePlugin(),
        ]

    def preview_cure(
        self,
        target_path: Path,
        *,
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
    ) -> Optional[CurePreview]:
        target = Path(target_path)
        if not target.exists() or target.is_symlink() or not target.is_file():
            return None
        if target.stat().st_size > MAX_CURE_FILE_BYTES:
            return None
        for plugin in self.plugins:
            plan = plugin.preview(
                target,
                target_member=target_member,
                malicious_markers=malicious_markers,
            )
            if plan is not None and plan.curable:
                return plan
        return None

    def cure_file(
        self,
        target_path: Path,
        *,
        reason: str = "Backup-first disinfection",
        target_member: Optional[str] = None,
        malicious_markers: tuple[bytes, ...] = (),
        rescan_callback: Optional[Callable[[Path], bool]] = None,
    ) -> CureResult:
        target = Path(target_path)
        if not target.exists() or target.is_symlink() or not target.is_file():
            return CureResult(
                success=False,
                cured=False,
                rolled_back=False,
                plugin_id="none",
                target_path=str(target),
                message="Target file missing, symlink, or non-regular file.",
            )
        if target.stat().st_size > MAX_CURE_FILE_BYTES:
            return CureResult(
                success=False,
                cured=False,
                rolled_back=False,
                plugin_id="none",
                target_path=str(target),
                message="Target exceeds maximum cure size budget.",
            )

        pre_sha = _sha256_bytes(target.read_bytes())
        preview = self.preview_cure(
            target, target_member=target_member, malicious_markers=malicious_markers
        )
        if preview is None:
            return CureResult(
                success=False,
                cured=False,
                rolled_back=False,
                plugin_id="none",
                target_path=str(target),
                pre_sha256=pre_sha,
                message="No safe clean-room cure transform available for this artifact.",
            )

        plugin = next(p for p in self.plugins if p.plugin_id == preview.plugin_id)

        # Step 1: Mandatory AEAD vault snapshot BEFORE any modification
        try:
            backup_entry = self.quarantine_service.isolate(
                target,
                verdict="pre_cure_backup",
                reason=f"{reason} (plugin={plugin.plugin_id})",
                remove_source=False,
            )
        except (OSError, QuarantineError) as exc:
            return CureResult(
                success=False,
                cured=False,
                rolled_back=False,
                plugin_id=plugin.plugin_id,
                target_path=str(target),
                pre_sha256=pre_sha,
                message=f"Pre-cure vault snapshot failed; aborting cure: {exc}",
            )

        # Step 2: Transform into isolated sibling temp file
        tmp_path = target.parent / f".{target.name}.cure.{uuid.uuid4().hex[:8]}.tmp"
        try:
            ok, removed_bytes, removed_members, cure_msg = plugin.cure_to_temp(
                target,
                tmp_path,
                target_member=target_member,
                malicious_markers=malicious_markers,
            )
            if not ok or not tmp_path.exists():
                self._audit(
                    action="cure_failed",
                    entry_id=backup_entry.entry_id,
                    target=target,
                    sha256=pre_sha,
                    success=False,
                    details=cure_msg,
                )
                return CureResult(
                    success=False,
                    cured=False,
                    rolled_back=False,
                    plugin_id=plugin.plugin_id,
                    target_path=str(target),
                    pre_cure_entry_id=backup_entry.entry_id,
                    pre_sha256=pre_sha,
                    structural_valid=False,
                    message=cure_msg,
                )

            # Step 3: Post-cure re-scan gate before replacing original on disk
            rescan_clean: Optional[bool] = None
            if rescan_callback is not None:
                rescan_clean = bool(rescan_callback(tmp_path))
                if not rescan_clean:
                    self._audit(
                        action="cure_rescan_rejected",
                        entry_id=backup_entry.entry_id,
                        target=target,
                        sha256=pre_sha,
                        success=False,
                        details="Post-cure re-scan detected remaining threats; original preserved.",
                    )
                    return CureResult(
                        success=False,
                        cured=False,
                        rolled_back=False,
                        plugin_id=plugin.plugin_id,
                        target_path=str(target),
                        pre_cure_entry_id=backup_entry.entry_id,
                        pre_sha256=pre_sha,
                        bytes_removed=removed_bytes,
                        members_removed=removed_members,
                        structural_valid=True,
                        rescan_clean=False,
                        message="Post-cure re-scan failed; original file untouched and backup retained.",
                    )

            post_sha = _sha256_bytes(tmp_path.read_bytes())
            os.replace(tmp_path, target)
            self._audit(
                action="cure_succeeded",
                entry_id=backup_entry.entry_id,
                target=target,
                sha256=post_sha,
                success=True,
                details=f"{cure_msg} (pre={pre_sha[:12]}, post={post_sha[:12]})",
            )
            return CureResult(
                success=True,
                cured=True,
                rolled_back=False,
                plugin_id=plugin.plugin_id,
                target_path=str(target),
                pre_cure_entry_id=backup_entry.entry_id,
                pre_sha256=pre_sha,
                post_sha256=post_sha,
                bytes_removed=removed_bytes,
                members_removed=removed_members,
                structural_valid=True,
                rescan_clean=rescan_clean,
                message=cure_msg,
            )
        finally:
            try:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    def rollback_cure(
        self, pre_cure_entry_id: str, *, overwrite: bool = True
    ) -> Path:
        restored = self.quarantine_service.restore(pre_cure_entry_id, overwrite=overwrite)
        self._audit(
            action="cure_rollback",
            entry_id=pre_cure_entry_id,
            target=restored,
            sha256="0" * 64,
            success=True,
            details=f"Rolled back cured file using pre-cure backup {pre_cure_entry_id}",
        )
        return restored

    def _audit(
        self,
        *,
        action: str,
        entry_id: str,
        target: Path,
        sha256: str,
        success: bool,
        details: str,
    ) -> None:
        if self.audit_log is None:
            return
        self.audit_log.record(
            action=action,
            entry_id=entry_id,
            original_path=str(target),
            sha256=sha256,
            state=action,
            success=success,
            details=details,
        )
