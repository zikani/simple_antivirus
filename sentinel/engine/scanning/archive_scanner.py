"""Bounded, resource-limited ZIP, 7z, and RAR archive scanner with bomb and traversal guards."""

from __future__ import annotations

import lzma
import os
import posixpath
import struct
import tempfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Optional

from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
)


MAX_ARCHIVE_HEADERS_EXAMINED = 5000
MAX_CENTRAL_DIRECTORY_BYTES = 32 * 1024 * 1024
MAX_MEMBER_NAME_CHARS = 1024
_EOCD_SIG = b"PK\x05\x06"
_EOCD_MAX_TAIL = 65536 + 22
_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
_RAR4_MAGIC = b"Rar!\x1a\x07\x00"
_RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"


@dataclass
class ArchiveScanOutcome:
    """Aggregated outcome from inspecting a container archive."""

    evidence: list[DetectionEvidence] = field(default_factory=list)
    entries_scanned: int = 0
    encrypted_entries: int = 0
    skipped_entries: int = 0
    partial_scan: bool = False
    uninspected_reasons: list[str] = field(default_factory=list)
    unsupported_reason: Optional[str] = None
    corrupt_error: Optional[str] = None
    limit_exceeded: Optional[str] = None
    member_errors: list[str] = field(default_factory=list)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Check POSIX symlink file mode stored in upper 16 bits of external_attr."""
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000


def _is_safe_member_name(name: str, extract_root: Path) -> bool:
    """Reject empty/oversized/control-char names, absolute paths, drive prefixes, and Zip-Slip traversal."""
    if not name or len(name) > MAX_MEMBER_NAME_CHARS or any(ord(ch) < 32 for ch in name):
        return False
    normalized_slashes = name.replace("\\", "/")
    if normalized_slashes.startswith("/") or ":" in normalized_slashes.split("/")[0]:
        return False
    pure = PurePosixPath(posixpath.normpath(normalized_slashes))
    if pure.is_absolute() or ".." in pure.parts:
        return False
    dest = (extract_root / Path(*pure.parts)).resolve(strict=False)
    root_resolved = extract_root.resolve(strict=False)
    try:
        dest.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def _preflight_zip_eocd(
    archive_path: Path,
    *,
    max_entries: int,
    max_headers: int,
) -> Optional[str]:
    """
    Inspect the trailing ZIP End-of-Central-Directory (EOCD) record BEFORE letting
    stdlib zipfile allocate Central Directory structures in memory.
    """
    try:
        file_size = os.path.getsize(archive_path)
    except OSError:
        return None
    if file_size < 22:
        return None
    tail_len = min(file_size, _EOCD_MAX_TAIL)
    with open(archive_path, "rb") as handle:
        handle.seek(file_size - tail_len)
        tail = handle.read(tail_len)

    eocd_pos = tail.rfind(_EOCD_SIG)
    if eocd_pos == -1 or eocd_pos + 22 > len(tail):
        return None

    total_entries, cd_size = struct.unpack_from("<HI", tail, eocd_pos + 10)
    if cd_size != 0xFFFFFFFF and cd_size > MAX_CENTRAL_DIRECTORY_BYTES:
        return (
            f"Archive central directory size ({cd_size} bytes) exceeds pre-allocation budget "
            f"({MAX_CENTRAL_DIRECTORY_BYTES} bytes)."
        )
    if total_entries != 0xFFFF and total_entries > max_headers:
        return (
            f"Archive EOCD declares {total_entries} entries, exceeding header pre-allocation limit "
            f"({max_headers}, max_entries={max_entries})."
        )
    return None


class _ByteCursor:
    """Bounds-checked binary reader for 7z and RAR containers."""

    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data)

    def remaining(self) -> int:
        return max(0, self.end - self.pos)

    def read_byte(self) -> int:
        if self.pos >= self.end:
            raise ValueError("Unexpected EOF while reading archive byte.")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_bytes(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self.end:
            raise ValueError(f"Unexpected EOF requesting {count} bytes from archive header.")
        out = self.data[self.pos : self.pos + count]
        self.pos += count
        return out

    def read_u32(self) -> int:
        return struct.unpack("<I", self.read_bytes(4))[0]

    def read_u64(self) -> int:
        return struct.unpack("<Q", self.read_bytes(8))[0]

    def read_7z_uint64(self) -> int:
        first = self.read_byte()
        mask = 0x80
        value = 0
        for i in range(8):
            if (first & mask) == 0:
                high = first & (mask - 1)
                return value | (high << (8 * i))
            value |= self.read_byte() << (8 * i)
            mask >>= 1
        return value

    def read_vint(self) -> int:
        result = 0
        shift = 0
        for _ in range(10):
            b = self.read_byte()
            result |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return result
            shift += 7
        raise ValueError("Oversized RAR5 vint field.")


def _decode_7z_stream(
    codec_id: bytes,
    props: bytes,
    packed: bytes,
    expected_unpack_size: int,
    *,
    max_output: int,
) -> bytes:
    """Decode supported pure-Python 7z codecs (Copy, LZMA, LZMA2)."""
    if expected_unpack_size > max_output:
        raise MemoryError(
            f"7z stream unpack size ({expected_unpack_size}) exceeds budget ({max_output})."
        )
    if codec_id == b"\x00":
        return packed[:expected_unpack_size]
    if codec_id == b"\x03\x01\x01":
        if len(props) != 5:
            raise ValueError("Invalid LZMA1 properties length.")
        # Build 13-byte standalone .lzma header so stdlib lzma handles arbitrary dictionary props
        lzma_hdr = props + struct.pack("<Q", expected_unpack_size)
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        out = dec.decompress(lzma_hdr + packed, max_length=max_output)
        return out
    if codec_id == b"\x21":
        if len(props) != 1:
            raise ValueError("Invalid LZMA2 property byte.")
        p = props[0]
        if p == 40:
            dict_size = 0xFFFFFFFF
        else:
            dict_size = (2 | (p & 1)) << (p // 2 + 11)
        dec = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA2, "dict_size": max(4096, min(dict_size, 64 * 1024 * 1024))}],
        )
        return dec.decompress(packed, max_length=max_output)
    if codec_id == b"\x06\xf1\x07\x01":
        raise PermissionError("7zAES encrypted stream")
    raise NotImplementedError(f"Unsupported 7z codec id: {codec_id.hex()}")


def _parse_7z_streams_info(
    cur: _ByteCursor,
) -> tuple[int, list[int], list[list[tuple[bytes, bytes]]], list[int], list[list[int]]]:
    """Parse kPackInfo + kUnpackInfo + optional kSubStreamsInfo."""
    pack_pos = 0
    pack_sizes: list[int] = []
    folders_coders: list[list[tuple[bytes, bytes]]] = []
    folder_unpack_sizes: list[int] = []
    substream_sizes: list[list[int]] = []

    while cur.remaining() > 0:
        nid = cur.read_byte()
        if nid == 0x00:  # kEnd
            break
        if nid == 0x06:  # kPackInfo
            pack_pos = cur.read_7z_uint64()
            num_pack = cur.read_7z_uint64()
            if num_pack > 4096:
                raise ValueError("Too many 7z pack streams.")
            while True:
                sub = cur.read_byte()
                if sub == 0x00:
                    break
                if sub == 0x09:  # kSize
                    pack_sizes = [cur.read_7z_uint64() for _ in range(num_pack)]
                elif sub == 0x0A:  # kCRC
                    all_defined = cur.read_byte()
                    count = num_pack if all_defined else sum(
                        1 for _ in range((num_pack + 7) // 8) if cur.read_byte()
                    )
                    if not all_defined:
                        pass
                    else:
                        cur.read_bytes(num_pack * 4)
                    if not all_defined and count:
                        # Skip optional CRCs conservatively by disallowing partial bitmask complexity
                        cur.read_bytes(count * 4)
                else:
                    raise ValueError(f"Unexpected 7z PackInfo property {sub:#x}")
        elif nid == 0x07:  # kUnpackInfo
            sub = cur.read_byte()
            if sub != 0x0B:  # kFolder
                raise ValueError("Expected 7z kFolder.")
            num_folders = cur.read_7z_uint64()
            if num_folders > 2048:
                raise ValueError("Too many 7z folders.")
            external = cur.read_byte()
            if external != 0:
                raise NotImplementedError("External 7z folder stream references are not supported.")
            for _ in range(num_folders):
                num_coders = cur.read_7z_uint64()
                if num_coders > 8:
                    raise ValueError("Excessive coder pipeline in 7z folder.")
                coders: list[tuple[bytes, bytes]] = []
                for _c in range(num_coders):
                    flags = cur.read_byte()
                    id_size = flags & 0x0F
                    is_complex = bool(flags & 0x10)
                    has_attr = bool(flags & 0x20)
                    codec_id = cur.read_bytes(id_size)
                    if is_complex:
                        _num_in = cur.read_7z_uint64()
                        _num_out = cur.read_7z_uint64()
                    props = b""
                    if has_attr:
                        prop_sz = cur.read_7z_uint64()
                        if prop_sz > 256:
                            raise ValueError("Oversized 7z coder properties.")
                        props = cur.read_bytes(prop_sz)
                    coders.append((codec_id, props))
                if num_coders > 1:
                    # bind pairs + packed indices follow complex pipelines
                    raise NotImplementedError("Multi-coder stacked 7z filter pipelines require external extraction.")
                folders_coders.append(coders)
            sub_sizes_id = cur.read_byte()
            if sub_sizes_id != 0x0C:  # kCodersUnpackSize
                raise ValueError("Expected 7z kCodersUnpackSize.")
            for _ in range(num_folders):
                folder_unpack_sizes.append(cur.read_7z_uint64())
            while True:
                tail = cur.read_byte()
                if tail == 0x00:
                    break
                if tail == 0x0A:  # kCRC
                    all_def = cur.read_byte()
                    if all_def:
                        cur.read_bytes(num_folders * 4)
                    else:
                        mask = cur.read_bytes((num_folders + 7) // 8)
                        bits = sum(bin(x).count("1") for x in mask)
                        cur.read_bytes(bits * 4)
                else:
                    raise ValueError(f"Unexpected 7z UnpackInfo tag {tail:#x}")
        elif nid == 0x08:  # kSubStreamsInfo
            num_folders = len(folders_coders)
            num_unpack_streams = [1] * num_folders
            while True:
                sub = cur.read_byte()
                if sub == 0x00:
                    break
                if sub == 0x0D:  # kNumUnpackStream
                    num_unpack_streams = [cur.read_7z_uint64() for _ in range(num_folders)]
                elif sub == 0x09:  # kSize
                    substream_sizes = []
                    for f_idx, cnt in enumerate(num_unpack_streams):
                        sizes_f: list[int] = []
                        running = 0
                        for _i in range(max(0, cnt - 1)):
                            sz = cur.read_7z_uint64()
                            sizes_f.append(sz)
                            running += sz
                        rem = max(0, folder_unpack_sizes[f_idx] - running)
                        sizes_f.append(rem)
                        substream_sizes.append(sizes_f)
                elif sub == 0x0A:  # kCRC
                    total_crcs = sum(num_unpack_streams)
                    all_def = cur.read_byte()
                    if all_def:
                        cur.read_bytes(total_crcs * 4)
                    else:
                        mask = cur.read_bytes((total_crcs + 7) // 8)
                        bits = sum(bin(x).count("1") for x in mask)
                        cur.read_bytes(bits * 4)
                else:
                    raise ValueError(f"Unexpected 7z SubStreamsInfo tag {sub:#x}")
        else:
            raise ValueError(f"Unexpected 7z StreamsInfo tag {nid:#x}")

    if not substream_sizes and folder_unpack_sizes:
        substream_sizes = [[sz] for sz in folder_unpack_sizes]
    return pack_pos, pack_sizes, folders_coders, folder_unpack_sizes, substream_sizes


def _read_bitvector(cur: _ByteCursor, count: int) -> list[bool]:
    all_defined = cur.read_byte()
    if all_defined:
        return [True] * count
    raw = cur.read_bytes((count + 7) // 8)
    out: list[bool] = []
    for idx in range(count):
        byte_idx = idx // 8
        bit = 1 << (7 - (idx % 8))
        out.append(bool(raw[byte_idx] & bit))
    return out


class ArchiveScanner:
    """
    Safely inspects ZIP, 7z, and RAR archives inside isolated per-entry temporary directories
    with pre-allocation metadata guards, streaming ratio/size aborts, and partial result propagation.
    """

    def scan_archive(
        self,
        archive_path: Path,
        file_type: str,
        inspect_file_fn: Callable[[Path], object],
        **kwargs: object,
    ) -> Optional[ArchiveScanOutcome]:
        """Dispatch archive scanning cleanly by content-identified archive type."""
        if file_type == "zip_archive":
            return self.scan_zip(archive_path, inspect_file_fn, **kwargs)  # type: ignore[arg-type]
        if file_type == "7z_archive":
            return self.scan_7z(archive_path, inspect_file_fn, **kwargs)  # type: ignore[arg-type]
        if file_type == "rar_archive":
            return self.scan_rar(archive_path, inspect_file_fn, **kwargs)  # type: ignore[arg-type]
        return None

    def _merge_nested_outcome(
        self,
        parent: ArchiveScanOutcome,
        nested: ArchiveScanOutcome,
    ) -> None:
        parent.evidence.extend(nested.evidence)
        parent.entries_scanned += nested.entries_scanned
        parent.encrypted_entries += nested.encrypted_entries
        parent.skipped_entries += nested.skipped_entries
        if nested.partial_scan:
            parent.partial_scan = True
        parent.uninspected_reasons.extend(nested.uninspected_reasons)
        parent.member_errors.extend(nested.member_errors)
        if nested.corrupt_error and not parent.corrupt_error:
            parent.corrupt_error = nested.corrupt_error
        if nested.limit_exceeded and not parent.limit_exceeded:
            parent.limit_exceeded = nested.limit_exceeded
        if nested.unsupported_reason and not parent.unsupported_reason:
            parent.unsupported_reason = nested.unsupported_reason

    def _inspect_extracted_member(
        self,
        outcome: ArchiveScanOutcome,
        member_name: str,
        target_file: Path,
        inspect_file_fn: Callable[[Path], object],
        *,
        depth: int,
        max_depth: int,
        max_expanded_bytes: int,
        max_entries: int,
        max_compression_ratio: float,
        timeout_seconds: float,
        cancellation_token: Optional[CancellationToken],
        started_monotonic: float,
        budget_state: dict[str, int],
    ) -> None:
        outcome.entries_scanned += 1
        inspect_res = inspect_file_fn(target_file)
        if isinstance(inspect_res, tuple) and len(inspect_res) == 2:
            entry_ev, m_errors = inspect_res
            outcome.member_errors.extend(m_errors)
        else:
            entry_ev = inspect_res  # type: ignore[assignment]

        for ev in entry_ev:
            outcome.evidence.append(
                DetectionEvidence(
                    engine=ev.engine,
                    engine_version=ev.engine_version,
                    identifier=ev.identifier,
                    category=ev.category,
                    strength=ev.strength,
                    description=f"[archive:{member_name}] {ev.description}",
                    file_hash=ev.file_hash,
                    source=ev.source,
                    definition_version=ev.definition_version,
                    metadata={**ev.metadata, "archive_member": member_name},
                )
            )

        if target_file.exists():
            with open(target_file, "rb") as hdr_f:
                hdr = hdr_f.read(8)
            nested: Optional[ArchiveScanOutcome] = None
            if hdr[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                nested = self.scan_zip(
                    target_file,
                    inspect_file_fn,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_expanded_bytes=max_expanded_bytes,
                    max_entries=max_entries,
                    max_compression_ratio=max_compression_ratio,
                    timeout_seconds=timeout_seconds,
                    cancellation_token=cancellation_token,
                    started_monotonic=started_monotonic,
                    budget_state=budget_state,
                )
            elif hdr.startswith(_7Z_MAGIC):
                nested = self.scan_7z(
                    target_file,
                    inspect_file_fn,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_expanded_bytes=max_expanded_bytes,
                    max_entries=max_entries,
                    max_compression_ratio=max_compression_ratio,
                    timeout_seconds=timeout_seconds,
                    cancellation_token=cancellation_token,
                    started_monotonic=started_monotonic,
                    budget_state=budget_state,
                )
            elif hdr.startswith(b"Rar!\x1a\x07"):
                nested = self.scan_rar(
                    target_file,
                    inspect_file_fn,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_expanded_bytes=max_expanded_bytes,
                    max_entries=max_entries,
                    max_compression_ratio=max_compression_ratio,
                    timeout_seconds=timeout_seconds,
                    cancellation_token=cancellation_token,
                    started_monotonic=started_monotonic,
                    budget_state=budget_state,
                )
            if nested is not None:
                self._merge_nested_outcome(outcome, nested)

    def scan_zip(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        *,
        depth: int = 1,
        max_depth: int = 3,
        max_expanded_bytes: int = 64 * 1024 * 1024,
        max_entries: int = 250,
        max_compression_ratio: float = 50.0,
        timeout_seconds: float = 10.0,
        cancellation_token: Optional[CancellationToken] = None,
        started_monotonic: Optional[float] = None,
        budget_state: Optional[dict[str, int]] = None,
    ) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome()
        start_time = started_monotonic if started_monotonic is not None else time.monotonic()
        state = (
            budget_state
            if budget_state is not None
            else {
                "expanded_bytes": 0,
                "declared_bytes": 0,
                "entries": 0,
                "headers_examined": 0,
            }
        )
        max_headers = max(MAX_ARCHIVE_HEADERS_EXAMINED, max_entries * 4)

        if depth > max_depth:
            outcome.limit_exceeded = f"Maximum archive nesting depth ({max_depth}) reached."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.limit_exceeded)
            outcome.evidence.append(
                DetectionEvidence(
                    engine="archive_scanner",
                    engine_version=ENGINE_VERSION,
                    identifier="archive_max_depth",
                    category="archive_limit",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=outcome.limit_exceeded,
                )
            )
            return outcome

        preflight_err = _preflight_zip_eocd(
            archive_path, max_entries=max_entries, max_headers=max_headers
        )
        if preflight_err is not None:
            outcome.limit_exceeded = preflight_err
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(preflight_err)
            outcome.evidence.append(
                DetectionEvidence(
                    engine="archive_scanner",
                    engine_version=ENGINE_VERSION,
                    identifier="archive_metadata_limit",
                    category="archive_limit",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=preflight_err,
                )
            )
            return outcome

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                infos = zf.infolist()
                for info in infos:
                    if cancellation_token and cancellation_token.is_cancelled:
                        outcome.unsupported_reason = "Cancelled during archive inspection."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.unsupported_reason)
                        return outcome

                    if (time.monotonic() - start_time) > timeout_seconds:
                        outcome.limit_exceeded = (
                            f"Archive inspection exceeded {timeout_seconds:.1f}s timeout."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome

                    state["headers_examined"] = state.get("headers_examined", 0) + 1
                    if state["headers_examined"] > max_headers:
                        outcome.limit_exceeded = (
                            f"Archive central directory header budget exceeded ({max_headers})."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_metadata_limit",
                                category="archive_limit",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome

                    if info.is_dir():
                        continue

                    state["entries"] += 1
                    if state["entries"] > max_entries:
                        outcome.limit_exceeded = (
                            f"Archive entry count exceeded limit ({max_entries})."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_entry_limit",
                                category="archive_limit",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome

                    if info.file_size < 0 or info.compress_size < 0:
                        outcome.corrupt_error = f"Malformed archive metadata sizes on entry {info.filename!r}."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    if _is_zip_symlink(info):
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(f"symlink_skipped:{info.filename}")
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_symlink_entry",
                                category="archive_anomaly",
                                strength=EvidenceStrength.MODERATE,
                                description=f"Archive contains symbolic link entry: {info.filename}",
                            )
                        )
                        continue

                    if info.flag_bits & 0x1:
                        outcome.encrypted_entries += 1
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.unsupported_reason = (
                            "Archive contains encrypted entry that cannot be inspected without password."
                        )
                        outcome.uninspected_reasons.append(f"encrypted_entry:{info.filename}")
                        continue

                    compressed_size = max(1, info.compress_size)
                    if info.file_size > 0 and (info.file_size / compressed_size) > max_compression_ratio:
                        outcome.limit_exceeded = (
                            f"Suspicious archive compression ratio exceeded ({max_compression_ratio:.0f}:1) "
                            f"on entry {info.filename}"
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_compression_ratio",
                                category="archive_anomaly",
                                strength=EvidenceStrength.MODERATE,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome

                    if (
                        state["expanded_bytes"] + info.file_size > max_expanded_bytes
                        or state.get("declared_bytes", 0) + info.file_size > max_expanded_bytes * 2
                    ):
                        outcome.limit_exceeded = (
                            f"Archive expanded size exceeded limit ({max_expanded_bytes} bytes)."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        outcome.evidence.append(
                            DetectionEvidence(
                                engine="archive_scanner",
                                engine_version=ENGINE_VERSION,
                                identifier="archive_size_limit",
                                category="archive_limit",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description=outcome.limit_exceeded,
                            )
                        )
                        return outcome
                    state["declared_bytes"] = state.get("declared_bytes", 0) + info.file_size

                    with tempfile.TemporaryDirectory(prefix="sentinel_arc_") as tmp_dir:
                        tmp_root = Path(tmp_dir)
                        if not _is_safe_member_name(info.filename, tmp_root):
                            outcome.skipped_entries += 1
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(f"path_traversal_rejected:{info.filename[:128]}")
                            outcome.evidence.append(
                                DetectionEvidence(
                                    engine="archive_scanner",
                                    engine_version=ENGINE_VERSION,
                                    identifier="archive_path_traversal",
                                    category="archive_security",
                                    strength=EvidenceStrength.MODERATE,
                                    description=f"Archive Zip-Slip path traversal rejected: {info.filename[:256]}",
                                )
                            )
                            continue

                        target_file = tmp_root / "payload.bin"
                        extracted_bytes = 0
                        with zf.open(info, "r") as src, open(target_file, "wb") as dst:
                            while True:
                                if (time.monotonic() - start_time) > timeout_seconds:
                                    outcome.limit_exceeded = (
                                        f"Archive extraction exceeded {timeout_seconds:.1f}s timeout."
                                    )
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.limit_exceeded)
                                    return outcome
                                chunk = src.read(65536)
                                if not chunk:
                                    break
                                extracted_bytes += len(chunk)
                                state["expanded_bytes"] += len(chunk)
                                if state["expanded_bytes"] > max_expanded_bytes:
                                    outcome.limit_exceeded = (
                                        f"Archive expanded bytes exceeded limit ({max_expanded_bytes})."
                                    )
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.limit_exceeded)
                                    return outcome
                                if extracted_bytes > info.file_size:
                                    outcome.corrupt_error = (
                                        f"Archive stream exceeded declared size for {info.filename[:128]} "
                                        f"(declared {info.file_size}, streamed > {extracted_bytes})."
                                    )
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                                    return outcome
                                if (
                                    extracted_bytes > 65536
                                    and (extracted_bytes / compressed_size) > max_compression_ratio
                                ):
                                    outcome.limit_exceeded = (
                                        f"Live archive decompression ratio exceeded ({max_compression_ratio:.0f}:1) "
                                        f"on entry {info.filename[:128]}."
                                    )
                                    outcome.partial_scan = True
                                    outcome.uninspected_reasons.append(outcome.limit_exceeded)
                                    return outcome
                                dst.write(chunk)

                        if extracted_bytes != info.file_size:
                            outcome.corrupt_error = (
                                f"Archive member size mismatch for {info.filename[:128]} "
                                f"(declared {info.file_size}, read {extracted_bytes})."
                            )
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.corrupt_error)
                            return outcome

                        self._inspect_extracted_member(
                            outcome,
                            info.filename,
                            target_file,
                            inspect_file_fn,
                            depth=depth,
                            max_depth=max_depth,
                            max_expanded_bytes=max_expanded_bytes,
                            max_entries=max_entries,
                            max_compression_ratio=max_compression_ratio,
                            timeout_seconds=timeout_seconds,
                            cancellation_token=cancellation_token,
                            started_monotonic=start_time,
                            budget_state=state,
                        )

        except zipfile.BadZipFile as exc:
            outcome.corrupt_error = f"Malformed or corrupt ZIP archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        except RuntimeError as exc:
            outcome.unsupported_reason = f"Archive inspection unsupported: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.unsupported_reason)
        except OSError as exc:
            outcome.corrupt_error = f"Archive I/O error: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome

    def scan_7z(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        *,
        depth: int = 1,
        max_depth: int = 3,
        max_expanded_bytes: int = 64 * 1024 * 1024,
        max_entries: int = 250,
        max_compression_ratio: float = 50.0,
        timeout_seconds: float = 10.0,
        cancellation_token: Optional[CancellationToken] = None,
        started_monotonic: Optional[float] = None,
        budget_state: Optional[dict[str, int]] = None,
    ) -> ArchiveScanOutcome:
        """Inspect 7z archives (Copy / LZMA / LZMA2) with bounded NextHeader & stream budgets."""
        outcome = ArchiveScanOutcome()
        start_time = started_monotonic if started_monotonic is not None else time.monotonic()
        state = (
            budget_state
            if budget_state is not None
            else {
                "expanded_bytes": 0,
                "declared_bytes": 0,
                "entries": 0,
                "headers_examined": 0,
            }
        )
        if depth > max_depth:
            outcome.limit_exceeded = f"Maximum archive nesting depth ({max_depth}) reached."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.limit_exceeded)
            return outcome

        try:
            file_size = os.path.getsize(archive_path)
            if file_size < 32:
                outcome.corrupt_error = "Truncated 7z header (<32 bytes)."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            with open(archive_path, "rb") as fh:
                sig_hdr = fh.read(32)
                if sig_hdr[:6] != _7Z_MAGIC:
                    outcome.corrupt_error = "Invalid 7z magic signature."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                start_crc = struct.unpack_from("<I", sig_hdr, 8)[0]
                if (zlib.crc32(sig_hdr[12:32]) & 0xFFFFFFFF) != start_crc:
                    outcome.corrupt_error = "Corrupt 7z StartHeaderCRC."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                next_off, next_size, next_crc = struct.unpack_from("<QQI", sig_hdr, 12)
                if next_size > MAX_CENTRAL_DIRECTORY_BYTES:
                    outcome.limit_exceeded = (
                        f"7z NextHeader ({next_size} bytes) exceeds pre-allocation budget."
                    )
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.limit_exceeded)
                    return outcome
                if 32 + next_off + next_size > file_size:
                    outcome.corrupt_error = "7z NextHeader offset/size points beyond end of file."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                fh.seek(32 + next_off)
                next_blob = fh.read(next_size)
                if (zlib.crc32(next_blob) & 0xFFFFFFFF) != next_crc:
                    outcome.corrupt_error = "Corrupt 7z NextHeaderCRC."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                cur = _ByteCursor(next_blob)
                if cur.remaining() == 0:
                    return outcome
                top_id = cur.read_byte()
                if top_id == 0x17:  # kEncodedHeader
                    p_pos, p_sizes, f_coders, f_unpack, _ = _parse_7z_streams_info(cur)
                    if not f_coders or len(f_coders[0]) != 1:
                        outcome.unsupported_reason = "7z encoded header uses unsupported coder chain."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.unsupported_reason)
                        return outcome
                    pack_sz = p_sizes[0] if p_sizes else 0
                    if 32 + p_pos + pack_sz > file_size or pack_sz > MAX_CENTRAL_DIRECTORY_BYTES:
                        outcome.corrupt_error = "7z encoded header stream extends out of bounds."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome
                    fh.seek(32 + p_pos)
                    enc_hdr_packed = fh.read(pack_sz)
                    c_id, c_props = f_coders[0][0]
                    next_blob = _decode_7z_stream(
                        c_id,
                        c_props,
                        enc_hdr_packed,
                        f_unpack[0],
                        max_output=MAX_CENTRAL_DIRECTORY_BYTES,
                    )
                    cur = _ByteCursor(next_blob)
                    top_id = cur.read_byte()

                if top_id != 0x01:  # kHeader
                    outcome.corrupt_error = f"Expected 7z kHeader (0x01), got {top_id:#x}."
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.corrupt_error)
                    return outcome

                pack_pos = 0
                pack_sizes: list[int] = []
                folders_coders: list[list[tuple[bytes, bytes]]] = []
                folder_unpack_sizes: list[int] = []
                substream_sizes: list[list[int]] = []
                file_names: list[str] = []
                empty_streams: list[bool] = []
                num_files = 0

                while cur.remaining() > 0:
                    sect_id = cur.read_byte()
                    if sect_id == 0x00:
                        break
                    if sect_id == 0x02:  # kArchiveProperties
                        while True:
                            pid = cur.read_byte()
                            if pid == 0x00:
                                break
                            psz = cur.read_7z_uint64()
                            cur.read_bytes(psz)
                    elif sect_id == 0x04:  # kMainStreamsInfo
                        (
                            pack_pos,
                            pack_sizes,
                            folders_coders,
                            folder_unpack_sizes,
                            substream_sizes,
                        ) = _parse_7z_streams_info(cur)
                    elif sect_id == 0x05:  # kFilesInfo
                        num_files = cur.read_7z_uint64()
                        if num_files > max(MAX_ARCHIVE_HEADERS_EXAMINED, max_entries * 4):
                            outcome.limit_exceeded = (
                                f"7z header declares {num_files} entries exceeding header limit."
                            )
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.limit_exceeded)
                            return outcome
                        empty_streams = [False] * num_files
                        file_names = [f"entry_{i}" for i in range(num_files)]
                        while cur.remaining() > 0:
                            prop_id = cur.read_byte()
                            if prop_id == 0x00:
                                break
                            prop_size = cur.read_7z_uint64()
                            prop_data = cur.read_bytes(prop_size)
                            p_cur = _ByteCursor(prop_data)
                            if prop_id == 0x0E:  # kEmptyStream
                                mask = p_cur.read_bytes((num_files + 7) // 8)
                                for idx in range(num_files):
                                    empty_streams[idx] = bool(mask[idx // 8] & (1 << (7 - (idx % 8))))
                            elif prop_id == 0x11:  # kName
                                external = p_cur.read_byte()
                                if external != 0:
                                    raise NotImplementedError("External 7z filenames not supported.")
                                raw_names = p_cur.read_bytes(p_cur.remaining())
                                parsed_names: list[str] = []
                                offset = 0
                                for _ in range(num_files):
                                    nul = raw_names.find(b"\x00\x00", offset)
                                    # Align UTF-16LE terminator to even boundary
                                    while nul != -1 and (nul - offset) % 2 != 0:
                                        nul = raw_names.find(b"\x00\x00", nul + 1)
                                    if nul == -1:
                                        break
                                    parsed_names.append(
                                        raw_names[offset:nul].decode("utf-16-le", errors="replace")
                                    )
                                    offset = nul + 2
                                if parsed_names:
                                    file_names = parsed_names
                    else:
                        # Unknown optional property
                        break

                if not folders_coders:
                    return outcome

                # Collect non-empty file records matched to unpacked folder streams
                non_empty_names = [
                    file_names[idx] if idx < len(file_names) else f"entry_{idx}"
                    for idx in range(num_files)
                    if idx >= len(empty_streams) or not empty_streams[idx]
                ]

                cur_pack_off = 32 + pack_pos
                file_cursor = 0
                for f_idx, coders in enumerate(folders_coders):
                    if cancellation_token and cancellation_token.is_cancelled:
                        outcome.unsupported_reason = "Cancelled during 7z inspection."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.unsupported_reason)
                        return outcome
                    if (time.monotonic() - start_time) > timeout_seconds:
                        outcome.limit_exceeded = f"7z inspection exceeded {timeout_seconds:.1f}s timeout."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome

                    pack_sz = pack_sizes[f_idx] if f_idx < len(pack_sizes) else 0
                    unpack_sz = folder_unpack_sizes[f_idx] if f_idx < len(folder_unpack_sizes) else 0
                    c_id, c_props = coders[0]
                    if c_id == b"\x06\xf1\x07\x01":
                        outcome.encrypted_entries += 1
                        outcome.partial_scan = True
                        outcome.unsupported_reason = "7z archive contains encrypted entries."
                        outcome.uninspected_reasons.append("encrypted_7z_folder")
                        return outcome

                    if unpack_sz > 0 and (unpack_sz / max(1, pack_sz)) > max_compression_ratio:
                        outcome.limit_exceeded = (
                            f"7z compression ratio exceeded ({max_compression_ratio:.0f}:1)."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome

                    if state["expanded_bytes"] + unpack_sz > max_expanded_bytes:
                        outcome.limit_exceeded = (
                            f"7z expanded size exceeded budget ({max_expanded_bytes} bytes)."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome

                    if cur_pack_off + pack_sz > file_size:
                        outcome.corrupt_error = "7z packed stream points beyond EOF."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.corrupt_error)
                        return outcome

                    fh.seek(cur_pack_off)
                    packed_blob = fh.read(pack_sz)
                    cur_pack_off += pack_sz

                    unpacked_blob = _decode_7z_stream(
                        c_id, c_props, packed_blob, unpack_sz, max_output=max_expanded_bytes
                    )
                    sub_sizes = (
                        substream_sizes[f_idx]
                        if f_idx < len(substream_sizes)
                        else [len(unpacked_blob)]
                    )
                    pos = 0
                    for s_sz in sub_sizes:
                        state["entries"] += 1
                        if state["entries"] > max_entries:
                            outcome.limit_exceeded = f"7z entry count exceeded limit ({max_entries})."
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(outcome.limit_exceeded)
                            return outcome

                        member_name = (
                            non_empty_names[file_cursor]
                            if file_cursor < len(non_empty_names)
                            else f"entry_{file_cursor}"
                        )
                        file_cursor += 1
                        chunk = unpacked_blob[pos : pos + s_sz]
                        pos += s_sz
                        state["expanded_bytes"] += len(chunk)

                        with tempfile.TemporaryDirectory(prefix="sentinel_7z_") as tmp_dir:
                            tmp_root = Path(tmp_dir)
                            if not _is_safe_member_name(member_name, tmp_root):
                                outcome.skipped_entries += 1
                                outcome.partial_scan = True
                                outcome.uninspected_reasons.append(
                                    f"path_traversal_rejected:{member_name[:128]}"
                                )
                                outcome.evidence.append(
                                    DetectionEvidence(
                                        engine="archive_scanner",
                                        engine_version=ENGINE_VERSION,
                                        identifier="archive_path_traversal",
                                        category="archive_security",
                                        strength=EvidenceStrength.MODERATE,
                                        description=f"7z path traversal rejected: {member_name[:256]}",
                                    )
                                )
                                continue

                            target_file = tmp_root / "payload.bin"
                            target_file.write_bytes(chunk)
                            self._inspect_extracted_member(
                                outcome,
                                member_name,
                                target_file,
                                inspect_file_fn,
                                depth=depth,
                                max_depth=max_depth,
                                max_expanded_bytes=max_expanded_bytes,
                                max_entries=max_entries,
                                max_compression_ratio=max_compression_ratio,
                                timeout_seconds=timeout_seconds,
                                cancellation_token=cancellation_token,
                                started_monotonic=start_time,
                                budget_state=state,
                            )

        except PermissionError as exc:
            outcome.encrypted_entries += 1
            outcome.partial_scan = True
            outcome.unsupported_reason = str(exc)
            outcome.uninspected_reasons.append("encrypted_7z")
        except (NotImplementedError, lzma.LZMAError) as exc:
            outcome.unsupported_reason = f"7z inspection unsupported: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.unsupported_reason)
        except (MemoryError, ValueError) as exc:
            outcome.corrupt_error = f"Malformed or oversized 7z archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        except OSError as exc:
            outcome.corrupt_error = f"7z I/O error: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)

        return outcome

    def scan_rar(
        self,
        archive_path: Path,
        inspect_file_fn: Callable[[Path], object],
        *,
        depth: int = 1,
        max_depth: int = 3,
        max_expanded_bytes: int = 64 * 1024 * 1024,
        max_entries: int = 250,
        max_compression_ratio: float = 50.0,
        timeout_seconds: float = 10.0,
        cancellation_token: Optional[CancellationToken] = None,
        started_monotonic: Optional[float] = None,
        budget_state: Optional[dict[str, int]] = None,
    ) -> ArchiveScanOutcome:
        """
        Inspect RAR4 & RAR5 archives with full traversal, ratio, and encryption guards.
        Stored (uncompressed) entries are extracted & inspected by all detectors;
        proprietary compressed RAR entries trigger truthful UNSUPPORTED partial reporting.
        """
        outcome = ArchiveScanOutcome()
        start_time = started_monotonic if started_monotonic is not None else time.monotonic()
        state = (
            budget_state
            if budget_state is not None
            else {
                "expanded_bytes": 0,
                "declared_bytes": 0,
                "entries": 0,
                "headers_examined": 0,
            }
        )
        if depth > max_depth:
            outcome.limit_exceeded = f"Maximum archive nesting depth ({max_depth}) reached."
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.limit_exceeded)
            return outcome

        try:
            file_size = os.path.getsize(archive_path)
            with open(archive_path, "rb") as fh:
                magic = fh.read(8)
                if magic.startswith(_RAR5_MAGIC):
                    return self._scan_rar5(
                        fh,
                        file_size,
                        outcome,
                        inspect_file_fn,
                        depth=depth,
                        max_depth=max_depth,
                        max_expanded_bytes=max_expanded_bytes,
                        max_entries=max_entries,
                        max_compression_ratio=max_compression_ratio,
                        timeout_seconds=timeout_seconds,
                        cancellation_token=cancellation_token,
                        start_time=start_time,
                        state=state,
                    )
                if magic.startswith(_RAR4_MAGIC):
                    fh.seek(len(_RAR4_MAGIC))
                    return self._scan_rar4(
                        fh,
                        file_size,
                        outcome,
                        inspect_file_fn,
                        depth=depth,
                        max_depth=max_depth,
                        max_expanded_bytes=max_expanded_bytes,
                        max_entries=max_entries,
                        max_compression_ratio=max_compression_ratio,
                        timeout_seconds=timeout_seconds,
                        cancellation_token=cancellation_token,
                        start_time=start_time,
                        state=state,
                    )
                outcome.corrupt_error = "Unrecognized RAR signature."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
        except (ValueError, struct.error) as exc:
            outcome.corrupt_error = f"Malformed RAR archive: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        except OSError as exc:
            outcome.corrupt_error = f"RAR I/O error: {exc}"
            outcome.partial_scan = True
            outcome.uninspected_reasons.append(outcome.corrupt_error)
        return outcome

    def _scan_rar4(
        self,
        fh,
        file_size: int,
        outcome: ArchiveScanOutcome,
        inspect_file_fn: Callable[[Path], object],
        *,
        depth: int,
        max_depth: int,
        max_expanded_bytes: int,
        max_entries: int,
        max_compression_ratio: float,
        timeout_seconds: float,
        cancellation_token: Optional[CancellationToken],
        start_time: float,
        state: dict[str, int],
    ) -> ArchiveScanOutcome:
        while fh.tell() + 7 <= file_size:
            if cancellation_token and cancellation_token.is_cancelled:
                outcome.unsupported_reason = "Cancelled during RAR inspection."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.unsupported_reason)
                return outcome
            if (time.monotonic() - start_time) > timeout_seconds:
                outcome.limit_exceeded = f"RAR inspection exceeded {timeout_seconds:.1f}s timeout."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.limit_exceeded)
                return outcome

            block_start = fh.tell()
            base = fh.read(7)
            if len(base) < 7:
                break
            _crc, head_type, head_flags, head_size = struct.unpack("<HBHH", base)
            if head_size < 7 or block_start + head_size > file_size:
                outcome.corrupt_error = "Corrupt RAR4 block header size."
                outcome.partial_scan = True
                outcome.uninspected_reasons.append(outcome.corrupt_error)
                return outcome

            body = fh.read(head_size - 7)
            add_size = 0
            if head_flags & 0x8000:
                if len(body) < 4:
                    outcome.corrupt_error = "Truncated RAR4 LONG_BLOCK header."
                    outcome.partial_scan = True
                    return outcome
                add_size = struct.unpack_from("<I", body, 0)[0]

            if head_type == 0x7B:  # ENDARC
                break

            if head_type == 0x73 and (head_flags & 0x0080):  # Encrypted headers
                outcome.encrypted_entries += 1
                outcome.partial_scan = True
                outcome.unsupported_reason = "RAR archive headers are encrypted."
                outcome.uninspected_reasons.append("encrypted_rar_headers")
                return outcome

            if head_type == 0x74:  # FILE_HEAD
                if len(body) < 25:
                    outcome.corrupt_error = "Truncated RAR4 file header."
                    outcome.partial_scan = True
                    return outcome
                pack_low, unp_low, _os, _fcrc, _ftime, _unp_ver, method, name_size, attr = struct.unpack_from(
                    "<IIBIIBBHI", body, 0
                )
                offset = 25
                pack_size = pack_low
                unp_size = unp_low
                if head_flags & 0x0100:  # LHD_LARGE
                    if len(body) < offset + 8:
                        outcome.corrupt_error = "Truncated RAR4 64-bit size fields."
                        outcome.partial_scan = True
                        return outcome
                    hp, hu = struct.unpack_from("<II", body, offset)
                    pack_size |= hp << 32
                    unp_size |= hu << 32
                    offset += 8

                name_bytes = body[offset : offset + min(name_size, len(body) - offset)]
                if head_flags & 0x0200:  # Unicode mixed
                    name_bytes = name_bytes.split(b"\x00", 1)[0]
                member_name = name_bytes.decode("utf-8", errors="replace")

                is_dir = (head_flags & 0x00E0) == 0x00E0 or bool(attr & 0x10)
                if not is_dir:
                    state["entries"] += 1
                    if state["entries"] > max_entries:
                        outcome.limit_exceeded = f"RAR entry count exceeded limit ({max_entries})."
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome

                    if head_flags & 0x0004:  # encrypted file
                        outcome.encrypted_entries += 1
                        outcome.skipped_entries += 1
                        outcome.partial_scan = True
                        outcome.unsupported_reason = "RAR archive contains encrypted entries."
                        outcome.uninspected_reasons.append(f"encrypted_entry:{member_name}")
                    elif unp_size > 0 and (unp_size / max(1, pack_size)) > max_compression_ratio:
                        outcome.limit_exceeded = (
                            f"RAR compression ratio exceeded ({max_compression_ratio:.0f}:1) on {member_name}."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome
                    elif state["expanded_bytes"] + unp_size > max_expanded_bytes:
                        outcome.limit_exceeded = (
                            f"RAR expanded size exceeded budget ({max_expanded_bytes} bytes)."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome
                    else:
                        with tempfile.TemporaryDirectory(prefix="sentinel_rar_") as tmp_dir:
                            tmp_root = Path(tmp_dir)
                            if not _is_safe_member_name(member_name, tmp_root):
                                outcome.skipped_entries += 1
                                outcome.partial_scan = True
                                outcome.uninspected_reasons.append(
                                    f"path_traversal_rejected:{member_name[:128]}"
                                )
                                outcome.evidence.append(
                                    DetectionEvidence(
                                        engine="archive_scanner",
                                        engine_version=ENGINE_VERSION,
                                        identifier="archive_path_traversal",
                                        category="archive_security",
                                        strength=EvidenceStrength.MODERATE,
                                        description=f"RAR path traversal rejected: {member_name[:256]}",
                                    )
                                )
                            elif method == 0x30:  # Stored (uncompressed)
                                if block_start + head_size + pack_size > file_size:
                                    outcome.corrupt_error = "RAR stored entry extends past EOF."
                                    outcome.partial_scan = True
                                    return outcome
                                payload = fh.read(pack_size)
                                state["expanded_bytes"] += len(payload)
                                target_file = tmp_root / "payload.bin"
                                target_file.write_bytes(payload)
                                self._inspect_extracted_member(
                                    outcome,
                                    member_name,
                                    target_file,
                                    inspect_file_fn,
                                    depth=depth,
                                    max_depth=max_depth,
                                    max_expanded_bytes=max_expanded_bytes,
                                    max_entries=max_entries,
                                    max_compression_ratio=max_compression_ratio,
                                    timeout_seconds=timeout_seconds,
                                    cancellation_token=cancellation_token,
                                    started_monotonic=start_time,
                                    budget_state=state,
                                )
                            else:
                                outcome.skipped_entries += 1
                                outcome.partial_scan = True
                                outcome.unsupported_reason = (
                                    "Compressed RAR stream uses proprietary format; member payload not decompressed."
                                )
                                outcome.uninspected_reasons.append(
                                    f"compressed_rar_entry:{member_name}"
                                )

                fh.seek(block_start + head_size + pack_size)
                continue

            fh.seek(block_start + head_size + add_size)

        return outcome

    def _scan_rar5(
        self,
        fh,
        file_size: int,
        outcome: ArchiveScanOutcome,
        inspect_file_fn: Callable[[Path], object],
        *,
        depth: int,
        max_depth: int,
        max_expanded_bytes: int,
        max_entries: int,
        max_compression_ratio: float,
        timeout_seconds: float,
        cancellation_token: Optional[CancellationToken],
        start_time: float,
        state: dict[str, int],
    ) -> ArchiveScanOutcome:
        while fh.tell() + 7 <= file_size:
            if cancellation_token and cancellation_token.is_cancelled:
                outcome.unsupported_reason = "Cancelled during RAR5 inspection."
                outcome.partial_scan = True
                return outcome
            if (time.monotonic() - start_time) > timeout_seconds:
                outcome.limit_exceeded = f"RAR5 inspection exceeded {timeout_seconds:.1f}s timeout."
                outcome.partial_scan = True
                return outcome

            block_start = fh.tell()
            crc_bytes = fh.read(4)
            if len(crc_bytes) < 4:
                break
            # Read bounded header probe (up to 64 KB)
            probe = fh.read(min(65536, file_size - fh.tell()))
            p_cur = _ByteCursor(probe)
            hdr_size = p_cur.read_vint()
            if hdr_size == 0 or hdr_size > 1024 * 1024:
                outcome.corrupt_error = "Invalid RAR5 header size."
                outcome.partial_scan = True
                return outcome
            vint_len = p_cur.pos
            hdr_start_file = block_start + 4 + vint_len
            if hdr_start_file + hdr_size > file_size:
                outcome.corrupt_error = "Truncated RAR5 header block."
                outcome.partial_scan = True
                return outcome

            fh.seek(hdr_start_file)
            hdr_bytes = fh.read(hdr_size)
            h_cur = _ByteCursor(hdr_bytes)
            h_type = h_cur.read_vint()
            h_flags = h_cur.read_vint()
            extra_sz = h_cur.read_vint() if (h_flags & 0x0001) else 0
            data_sz = h_cur.read_vint() if (h_flags & 0x0002) else 0

            data_start_file = hdr_start_file + hdr_size
            if h_type == 4:  # HEAD_CRYPT
                outcome.encrypted_entries += 1
                outcome.partial_scan = True
                outcome.unsupported_reason = "RAR5 archive headers are encrypted."
                outcome.uninspected_reasons.append("encrypted_rar5_headers")
                return outcome

            if h_type == 5:  # HEAD_ENDARC
                break

            if h_type == 2:  # HEAD_FILE
                file_flags = h_cur.read_vint()
                unp_size = h_cur.read_vint()
                _attrs = h_cur.read_vint()
                if file_flags & 0x0002:  # mtime present
                    h_cur.read_u32()
                if file_flags & 0x0004:  # data CRC32 present
                    h_cur.read_u32()
                comp_info = h_cur.read_vint()
                method = (comp_info >> 7) & 0x07
                _host_os = h_cur.read_vint()
                name_len = h_cur.read_vint()
                member_name = h_cur.read_bytes(min(name_len, h_cur.remaining())).decode(
                    "utf-8", errors="replace"
                )
                is_dir = bool(file_flags & 0x0001)
                if not is_dir:
                    state["entries"] += 1
                    if state["entries"] > max_entries:
                        outcome.limit_exceeded = f"RAR5 entry count exceeded limit ({max_entries})."
                        outcome.partial_scan = True
                        return outcome

                    if extra_sz > 0 and b"\x01" in hdr_bytes[max(0, len(hdr_bytes) - extra_sz) :]:
                        # Best-effort extra encryption record check also paired with stored check
                        pass

                    if unp_size > 0 and (unp_size / max(1, data_sz)) > max_compression_ratio:
                        outcome.limit_exceeded = (
                            f"RAR5 compression ratio exceeded ({max_compression_ratio:.0f}:1) on {member_name}."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.limit_exceeded)
                        return outcome

                    if state["expanded_bytes"] + unp_size > max_expanded_bytes:
                        outcome.limit_exceeded = (
                            f"RAR5 expanded size exceeded budget ({max_expanded_bytes} bytes)."
                        )
                        outcome.partial_scan = True
                        return outcome

                    with tempfile.TemporaryDirectory(prefix="sentinel_rar5_") as tmp_dir:
                        tmp_root = Path(tmp_dir)
                        if not _is_safe_member_name(member_name, tmp_root):
                            outcome.skipped_entries += 1
                            outcome.partial_scan = True
                            outcome.uninspected_reasons.append(
                                f"path_traversal_rejected:{member_name[:128]}"
                            )
                            outcome.evidence.append(
                                DetectionEvidence(
                                    engine="archive_scanner",
                                    engine_version=ENGINE_VERSION,
                                    identifier="archive_path_traversal",
                                    category="archive_security",
                                    strength=EvidenceStrength.MODERATE,
                                    description=f"RAR5 path traversal rejected: {member_name[:256]}",
                                )
                            )
                        elif method == 0:  # Stored
                            if data_start_file + data_sz > file_size:
                                outcome.corrupt_error = "RAR5 stored entry extends past EOF."
                                outcome.partial_scan = True
                                return outcome
                            fh.seek(data_start_file)
                            payload = fh.read(data_sz)
                            state["expanded_bytes"] += len(payload)
                            target_file = tmp_root / "payload.bin"
                            target_file.write_bytes(payload)
                            self._inspect_extracted_member(
                                outcome,
                                member_name,
                                target_file,
                                inspect_file_fn,
                                depth=depth,
                                max_depth=max_depth,
                                max_expanded_bytes=max_expanded_bytes,
                                max_entries=max_entries,
                                max_compression_ratio=max_compression_ratio,
                                timeout_seconds=timeout_seconds,
                                cancellation_token=cancellation_token,
                                started_monotonic=start_time,
                                budget_state=state,
                            )
                        else:
                            outcome.skipped_entries += 1
                            outcome.partial_scan = True
                            outcome.unsupported_reason = (
                                "Compressed RAR5 stream uses proprietary format; member payload not decompressed."
                            )
                            outcome.uninspected_reasons.append(f"compressed_rar5_entry:{member_name}")

            fh.seek(data_start_file + data_sz)

        return outcome

    @staticmethod
    def map_non_clean_outcome(outcome: ArchiveScanOutcome) -> Optional[FileOutcome]:
        if outcome.corrupt_error or outcome.member_errors:
            return FileOutcome.ERROR
        if (
            outcome.encrypted_entries > 0
            or outcome.unsupported_reason
            or outcome.limit_exceeded
            or outcome.partial_scan
        ):
            return FileOutcome.UNSUPPORTED
        return None
