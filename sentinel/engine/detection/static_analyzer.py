"""Safe pure-Python static PE parser and anomaly inspector."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.models import DetectionEvidence, EvidenceStrength
from sentinel.engine.scanning.file_reader import read_bounded_bytes

SUSPICIOUS_API_IMPORTS = (
    b"CreateRemoteThread",
    b"WriteProcessMemory",
    b"VirtualAllocEx",
    b"NtUnmapViewOfSection",
    b"QueueUserAPC",
    b"SetWindowsHookEx",
    b"IsDebuggerPresent",
)


@dataclass
class PEInfo:
    valid: bool
    machine: int = 0
    is_64bit: bool = False
    section_count: int = 0
    has_security_directory: bool = False
    section_names: list[str] = field(default_factory=list)
    max_section_entropy: float = 0.0
    malformed_reason: Optional[str] = None


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def parse_pe_bytes(data: bytes) -> PEInfo:
    """Safely parse essential DOS/COFF/Optional/Section PE headers with full bounds checks."""
    if len(data) < 64 or data[:2] != b"MZ":
        return PEInfo(valid=False, malformed_reason="Missing DOS MZ header or truncated stub.")

    pe_offset = struct.unpack_from("<I", data, 60)[0]
    if pe_offset < 64 or pe_offset + 24 > len(data):
        return PEInfo(valid=False, malformed_reason="Truncated or out-of-bounds PE header offset.")

    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return PEInfo(valid=False, malformed_reason="Missing PE\\x00\\x00 signature.")

    coff_offset = pe_offset + 4
    machine, section_count, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_offset
    )

    opt_offset = coff_offset + 20
    if opt_size < 2 or opt_size > 4096 or opt_offset + opt_size > len(data):
        return PEInfo(
            valid=False,
            machine=machine,
            section_count=section_count,
            malformed_reason="PE Optional Header size is invalid or extends past file bounds.",
        )

    magic = struct.unpack_from("<H", data, opt_offset)[0]
    if magic not in (0x10B, 0x20B):
        return PEInfo(
            valid=False,
            machine=machine,
            section_count=section_count,
            malformed_reason=f"Unsupported or invalid PE Optional Header magic ({magic:#x}).",
        )
    is_64bit = magic == 0x20B

    has_sec_dir = False
    # Security DataDirectory is index 4 (offset 128 in PE32, 144 in PE32+)
    sec_dir_rel = 144 if is_64bit else 128
    if opt_size >= sec_dir_rel + 8:
        sec_va, sec_size = struct.unpack_from("<II", data, opt_offset + sec_dir_rel)
        has_sec_dir = sec_va > 0 and sec_size >= 8

    sections_offset = opt_offset + opt_size
    max_entropy = 0.0
    names: list[str] = []
    if section_count > 96:
        return PEInfo(
            valid=False,
            machine=machine,
            is_64bit=is_64bit,
            section_count=section_count,
            malformed_reason=f"Unusually high PE section count ({section_count}).",
        )

    raw_ranges: list[tuple[int, int]] = []
    for idx in range(section_count):
        entry_off = sections_offset + idx * 40
        if entry_off + 40 > len(data):
            return PEInfo(
                valid=False,
                machine=machine,
                is_64bit=is_64bit,
                section_count=section_count,
                has_security_directory=has_sec_dir,
                section_names=names,
                malformed_reason="PE section header table is truncated.",
            )
        raw_name = data[entry_off : entry_off + 8].split(b"\x00", 1)[0]
        sec_name = raw_name.decode("ascii", errors="replace")
        names.append(sec_name)

        size_raw, ptr_raw = struct.unpack_from("<II", data, entry_off + 16)
        if size_raw > 0x7FFF0000 or ptr_raw > 0x7FFF0000:
            return PEInfo(
                valid=False,
                machine=machine,
                is_64bit=is_64bit,
                section_count=section_count,
                has_security_directory=has_sec_dir,
                section_names=names,
                malformed_reason=f"Section {sec_name!r} has out-of-range raw file pointers.",
            )
        if ptr_raw > 0 and size_raw > 0:
            for prev_start, prev_end in raw_ranges:
                if ptr_raw < prev_end and (ptr_raw + size_raw) > prev_start:
                    return PEInfo(
                        valid=False,
                        machine=machine,
                        is_64bit=is_64bit,
                        section_count=section_count,
                        has_security_directory=has_sec_dir,
                        section_names=names,
                        malformed_reason=f"Section {sec_name!r} overlaps preceding raw section layout.",
                    )
            raw_ranges.append((ptr_raw, ptr_raw + size_raw))
        if ptr_raw > 0 and size_raw > 0 and ptr_raw < len(data):
            end = min(len(data), ptr_raw + min(size_raw, 1024 * 1024))
            ent = shannon_entropy(data[ptr_raw:end])
            if ent > max_entropy:
                max_entropy = ent

    return PEInfo(
        valid=True,
        machine=machine,
        is_64bit=is_64bit,
        section_count=section_count,
        has_security_directory=has_sec_dir,
        section_names=names,
        max_section_entropy=round(max_entropy, 2),
    )


class PEStaticAnalyzer(BaseDetector):
    """
    Inspects Windows PE structure, section entropy, Authenticode signature presence, and API symbols.
    Characteristics are emitted strictly as contextual static evidence.
    """

    name = "pe_static_analyzer"
    version = "1.1.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if context.file_type not in ("pe_executable", "mz_binary") and not (
            context.header.startswith(b"MZ")
        ):
            return []

        data = read_bounded_bytes(context.path, max_bytes=4 * 1024 * 1024)
        info = parse_pe_bytes(data)
        evidence: list[DetectionEvidence] = []

        if not info.valid:
            if context.header.startswith(b"MZ"):
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        identifier="malformed_pe_headers",
                        category="pe_structure",
                        strength=EvidenceStrength.WEAK_CONTEXT,
                        description=info.malformed_reason or "Malformed PE header.",
                        file_hash=context.sha256,
                    )
                )
            return evidence

        if not info.has_security_directory:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="pe_unsigned",
                    category="pe_signature",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="PE executable does not carry an Authenticode security directory.",
                    file_hash=context.sha256,
                )
            )

        if info.max_section_entropy >= 7.3:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="pe_high_entropy_section",
                    category="pe_entropy",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=(
                        f"PE contains high-entropy section ({info.max_section_entropy:.2f}/8.0), "
                        "often caused by packing or compression."
                    ),
                    file_hash=context.sha256,
                    metadata={"max_entropy": info.max_section_entropy},
                )
            )

        matched_apis = [
            api.decode("ascii") for api in SUSPICIOUS_API_IMPORTS if api in data
        ]
        if len(matched_apis) >= 3:
            strength = (
                EvidenceStrength.MODERATE
                if (not info.has_security_directory and info.max_section_entropy >= 7.3)
                else EvidenceStrength.WEAK_CONTEXT
            )
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="pe_injection_api_cluster",
                    category="pe_imports",
                    strength=strength,
                    description=f"PE references multiple memory/thread APIs: {', '.join(matched_apis[:4])}",
                    file_hash=context.sha256,
                    metadata={"apis": matched_apis},
                )
            )

        return evidence
