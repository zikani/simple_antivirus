"""Bounded 7z archive plugin supporting Copy, LZMA1, LZMA2, solid streams, and encryption detection."""

from __future__ import annotations

import lzma
import os
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Optional

from sentinel.engine.scanning.archive.base import (
    ArchivePlugin,
    ArchiveScanContext,
    ByteCursor,
    add_limit_evidence,
    add_traversal_evidence,
    is_safe_member_name,
)
from sentinel.engine.scanning.archive.limits import MAX_CENTRAL_DIRECTORY_BYTES
from sentinel.engine.scanning.archive.result import (
    ArchiveScanOutcome,
    EntryOutcomeStatus,
    EntryResult,
)

_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"


def _decode_7z_stream(
    codec_id: bytes,
    props: bytes,
    packed: bytes,
    expected_unpack_size: int,
    *,
    max_output: int,
) -> bytes:
    if expected_unpack_size > max_output:
        raise MemoryError(
            f"7z stream unpack size ({expected_unpack_size}) exceeds budget ({max_output})."
        )
    if codec_id == b"\x00":
        if len(packed) != expected_unpack_size:
            raise ValueError(
                "7z Copy stream length does not match its declared unpack size."
            )
        return packed
    if codec_id == b"\x03\x01\x01":
        if len(props) != 5:
            raise ValueError("Invalid LZMA1 properties length.")
        lzma_hdr = props + struct.pack("<Q", expected_unpack_size)
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        decoded = dec.decompress(lzma_hdr + packed, max_length=max_output)
        if len(decoded) != expected_unpack_size or not dec.eof:
            raise ValueError("Truncated or size-mismatched 7z LZMA1 stream.")
        return decoded
    if codec_id == b"\x21":
        if len(props) != 1:
            raise ValueError("Invalid LZMA2 property byte.")
        p = props[0]
        dict_size = 0xFFFFFFFF if p == 40 else ((2 | (p & 1)) << (p // 2 + 11))
        dec = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[
                {
                    "id": lzma.FILTER_LZMA2,
                    "dict_size": max(4096, min(dict_size, 64 * 1024 * 1024)),
                }
            ],
        )
        decoded = dec.decompress(packed, max_length=max_output)
        if len(decoded) != expected_unpack_size or not dec.eof:
            raise ValueError("Truncated or size-mismatched 7z LZMA2 stream.")
        return decoded
    if codec_id == b"\x06\xf1\x07\x01":
        raise PermissionError("7zAES encrypted stream")
    raise NotImplementedError(f"Unsupported 7z codec id: {codec_id.hex()}")


def _parse_7z_streams_info(
    cur: ByteCursor,
) -> tuple[int, list[int], list[list[tuple[bytes, bytes]]], list[int], list[list[int]]]:
    pack_pos = 0
    pack_sizes: list[int] = []
    num_pack_streams: Optional[int] = None
    folders_coders: list[list[tuple[bytes, bytes]]] = []
    folder_unpack_sizes: list[int] = []
    substream_sizes: list[list[int]] = []

    while cur.remaining() > 0:
        nid = cur.read_byte()
        if nid == 0x00:
            break
        if nid == 0x06:  # kPackInfo
            pack_pos = cur.read_7z_uint64()
            num_pack = cur.read_7z_uint64()
            if num_pack > 4096:
                raise ValueError("Too many 7z pack streams.")
            num_pack_streams = num_pack
            while True:
                sub = cur.read_byte()
                if sub == 0x00:
                    break
                if sub == 0x09:
                    pack_sizes = [cur.read_7z_uint64() for _ in range(num_pack)]
                elif sub == 0x0A:
                    all_defined = cur.read_byte()
                    if all_defined:
                        cur.read_bytes(num_pack * 4)
                    else:
                        mask = cur.read_bytes((num_pack + 7) // 8)
                        bits = sum(bin(x).count("1") for x in mask)
                        cur.read_bytes(bits * 4)
                else:
                    raise ValueError(f"Unexpected 7z PackInfo property {sub:#x}")
        elif nid == 0x07:  # kUnpackInfo
            sub = cur.read_byte()
            if sub != 0x0B:
                raise ValueError("Expected 7z kFolder.")
            num_folders = cur.read_7z_uint64()
            if num_folders > 2048:
                raise ValueError("Too many 7z folders.")
            external = cur.read_byte()
            if external != 0:
                raise NotImplementedError("External 7z folder stream references are not supported.")
            for _ in range(num_folders):
                num_coders = cur.read_7z_uint64()
                if num_coders < 1:
                    raise ValueError("7z folder declares no coder.")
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
                        num_in = cur.read_7z_uint64()
                        num_out = cur.read_7z_uint64()
                        if num_in != 1 or num_out != 1:
                            raise NotImplementedError(
                                "7z coder with multiple input/output streams is unsupported."
                            )
                    props = b""
                    if has_attr:
                        prop_sz = cur.read_7z_uint64()
                        if prop_sz > 256:
                            raise ValueError("Oversized 7z coder properties.")
                        props = cur.read_bytes(prop_sz)
                    coders.append((codec_id, props))
                if num_coders > 1:
                    raise NotImplementedError("Multi-coder stacked 7z filter pipelines require external extraction.")
                folders_coders.append(coders)
            sub_sizes_id = cur.read_byte()
            if sub_sizes_id != 0x0C:
                raise ValueError("Expected 7z kCodersUnpackSize.")
            for _ in range(num_folders):
                folder_unpack_sizes.append(cur.read_7z_uint64())
            if len(folder_unpack_sizes) != num_folders:
                raise ValueError("7z folder unpack-size count does not match folder count.")
            while True:
                tail = cur.read_byte()
                if tail == 0x00:
                    break
                if tail == 0x0A:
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
                if sub == 0x0D:
                    num_unpack_streams = [cur.read_7z_uint64() for _ in range(num_folders)]
                    if any(count < 1 or count > 4096 for count in num_unpack_streams):
                        raise ValueError("Invalid or excessive 7z unpack substream count.")
                elif sub == 0x09:
                    substream_sizes = []
                    for f_idx, cnt in enumerate(num_unpack_streams):
                        sizes_f: list[int] = []
                        running = 0
                        for _i in range(max(0, cnt - 1)):
                            sz = cur.read_7z_uint64()
                            sizes_f.append(sz)
                            running += sz
                        if running > folder_unpack_sizes[f_idx]:
                            raise ValueError(
                                "7z substream sizes exceed the folder unpack size."
                            )
                        rem = folder_unpack_sizes[f_idx] - running
                        sizes_f.append(rem)
                        substream_sizes.append(sizes_f)
                elif sub == 0x0A:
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
    if folders_coders:
        if num_pack_streams is None or len(pack_sizes) != num_pack_streams:
            raise ValueError("7z pack stream sizes are missing or inconsistent.")
        if num_pack_streams != len(folders_coders):
            raise NotImplementedError(
                "7z folders with multiple packed streams are unsupported."
            )
        if len(folder_unpack_sizes) != len(folders_coders):
            raise ValueError("7z folder unpack-size metadata is incomplete.")
        if len(substream_sizes) != len(folders_coders):
            raise ValueError("7z folder substream metadata is incomplete.")
        for folder_size, sizes in zip(folder_unpack_sizes, substream_sizes):
            if any(size < 0 for size in sizes) or sum(sizes) != folder_size:
                raise ValueError("7z substream sizes do not match folder unpack size.")
    return pack_pos, pack_sizes, folders_coders, folder_unpack_sizes, substream_sizes


class SevenZipArchivePlugin(ArchivePlugin):
    """7z format plugin supporting Copy/LZMA/LZMA2 solid streams and encryption detection."""

    plugin_id = "7z"
    format_name = "7-Zip Archive"
    supported_types = ("7z_archive",)
    priority = 100

    def can_handle(self, path: Path, header: bytes, file_type: str = "") -> bool:
        return file_type == "7z_archive" or header.startswith(_7Z_MAGIC)

    def scan(self, archive_path: Path, context: ArchiveScanContext) -> ArchiveScanOutcome:
        outcome = ArchiveScanOutcome(plugin_id=self.plugin_id)
        budget = context.budget

        depth_err = budget.check_depth()
        if depth_err:
            add_limit_evidence(outcome, identifier="archive_max_depth", description=depth_err)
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
                    msg = f"7z NextHeader ({next_size} bytes) exceeds pre-allocation budget."
                    add_limit_evidence(outcome, identifier="archive_metadata_limit", description=msg)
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

                cur = ByteCursor(next_blob)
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
                    cur = ByteCursor(next_blob)
                    top_id = cur.read_byte()

                if top_id != 0x01:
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
                    if sect_id == 0x02:
                        while True:
                            pid = cur.read_byte()
                            if pid == 0x00:
                                break
                            psz = cur.read_7z_uint64()
                            cur.read_bytes(psz)
                    elif sect_id == 0x04:
                        (
                            pack_pos,
                            pack_sizes,
                            folders_coders,
                            folder_unpack_sizes,
                            substream_sizes,
                        ) = _parse_7z_streams_info(cur)
                    elif sect_id == 0x05:
                        num_files = cur.read_7z_uint64()
                        max_hdrs = int(budget.max_headers_examined or 5000)
                        if num_files > max_hdrs:
                            msg = f"7z header declares {num_files} entries exceeding header limit."
                            add_limit_evidence(outcome, identifier="archive_metadata_limit", description=msg)
                            return outcome
                        empty_streams = [False] * num_files
                        file_names = [f"entry_{i}" for i in range(num_files)]
                        while cur.remaining() > 0:
                            prop_id = cur.read_byte()
                            if prop_id == 0x00:
                                break
                            prop_size = cur.read_7z_uint64()
                            prop_data = cur.read_bytes(prop_size)
                            p_cur = ByteCursor(prop_data)
                            if prop_id == 0x0E:
                                mask = p_cur.read_bytes((num_files + 7) // 8)
                                for idx in range(num_files):
                                    empty_streams[idx] = bool(mask[idx // 8] & (1 << (7 - (idx % 8))))
                            elif prop_id == 0x11:
                                external = p_cur.read_byte()
                                if external != 0:
                                    raise NotImplementedError("External 7z filenames not supported.")
                                raw_names = p_cur.read_bytes(p_cur.remaining())
                                parsed_names: list[str] = []
                                offset = 0
                                for _ in range(num_files):
                                    nul = raw_names.find(b"\x00\x00", offset)
                                    while nul != -1 and (nul - offset) % 2 != 0:
                                        nul = raw_names.find(b"\x00\x00", nul + 1)
                                    if nul == -1:
                                        break
                                    parsed_names.append(raw_names[offset:nul].decode("utf-16-le", errors="replace"))
                                    offset = nul + 2
                                if parsed_names:
                                    file_names = parsed_names
                    else:
                        raise NotImplementedError(
                            f"Unsupported 7z header section: {sect_id:#x}"
                        )

                if not folders_coders:
                    # A header with non-empty entries but no decoded stream metadata
                    # is not a successful scan. Empty archives and archives whose
                    # entries are explicitly marked as empty remain valid.
                    if any(not is_empty for is_empty in empty_streams):
                        outcome.unsupported_reason = (
                            "7z archive contains non-empty entries without supported stream metadata."
                        )
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(outcome.unsupported_reason)
                    return outcome

                non_empty_names = [
                    file_names[idx] if idx < len(file_names) else f"entry_{idx}"
                    for idx in range(num_files)
                    if idx >= len(empty_streams) or not empty_streams[idx]
                ]
                declared_substreams = sum(len(sizes) for sizes in substream_sizes)
                if declared_substreams != len(non_empty_names):
                    outcome.unsupported_reason = (
                        "7z file-entry count does not match decoded substream metadata."
                    )
                    outcome.partial_scan = True
                    outcome.uninspected_reasons.append(outcome.unsupported_reason)
                    return outcome

                cur_pack_off = 32 + pack_pos
                file_cursor = 0
                for f_idx, coders in enumerate(folders_coders):
                    cancel_err = budget.check_cancelled()
                    if cancel_err:
                        outcome.unsupported_reason = cancel_err
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(cancel_err)
                        return outcome
                    timeout_err = budget.check_timeout()
                    if timeout_err:
                        outcome.limit_exceeded = timeout_err
                        outcome.partial_scan = True
                        outcome.uninspected_reasons.append(timeout_err)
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

                    if unpack_sz > 0 and (unpack_sz / max(1, pack_sz)) > budget.max_compression_ratio:
                        msg = f"7z compression ratio exceeded ({budget.max_compression_ratio:.0f}:1)."
                        add_limit_evidence(outcome, identifier="archive_compression_ratio", description=msg)
                        return outcome

                    if budget.state.get("expanded_bytes", 0) + unpack_sz > budget.max_expanded_bytes:
                        msg = f"7z expanded size exceeded budget ({budget.max_expanded_bytes} bytes)."
                        add_limit_evidence(outcome, identifier="archive_size_limit", description=msg)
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
                        c_id,
                        c_props,
                        packed_blob,
                        unpack_sz,
                        max_output=budget.max_expanded_bytes,
                    )
                    sub_sizes = (
                        substream_sizes[f_idx]
                        if f_idx < len(substream_sizes)
                        else [len(unpacked_blob)]
                    )
                    pos = 0
                    for s_sz in sub_sizes:
                        reserve_err = budget.reserve_entry(declared_size=0)
                        if reserve_err:
                            add_limit_evidence(outcome, identifier="archive_entry_limit", description=reserve_err)
                            return outcome

                        member_name = (
                            non_empty_names[file_cursor]
                            if file_cursor < len(non_empty_names)
                            else f"entry_{file_cursor}"
                        )
                        file_cursor += 1
                        chunk = unpacked_blob[pos : pos + s_sz]
                        pos += s_sz
                        byte_err = budget.consume_bytes(len(chunk))
                        if byte_err:
                            add_limit_evidence(outcome, identifier="archive_size_limit", description=byte_err)
                            return outcome

                        with tempfile.TemporaryDirectory(prefix="sentinel_7z_") as tmp_dir:
                            tmp_root = Path(tmp_dir)
                            if not is_safe_member_name(member_name, tmp_root):
                                add_traversal_evidence(outcome, member_name=member_name, plugin_id=self.plugin_id)
                                continue

                            target_file = tmp_root / "payload.bin"
                            target_file.write_bytes(chunk)
                            context.inspect_extracted_member(
                                outcome, member_name, target_file, plugin_id=self.plugin_id
                            )

        except PermissionError as exc:
            outcome.encrypted_entries += 1
            outcome.partial_scan = True
            outcome.unsupported_reason = str(exc)
            outcome.uninspected_reasons.append("encrypted_7z")
            outcome.entry_results.append(
                EntryResult("7z_encrypted", EntryOutcomeStatus.ENCRYPTED, detail=str(exc), plugin_id=self.plugin_id)
            )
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
