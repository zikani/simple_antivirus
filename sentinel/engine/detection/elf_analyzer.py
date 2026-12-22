"""Safe pure-Python ELF binary parser and static anomaly inspector."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.detection.static_analyzer import shannon_entropy
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

_PT_LOAD = 1
_PT_INTERP = 3
_PT_GNU_STACK = 0x6474E551
_PF_X = 0x1
_PF_W = 0x2

_SUSPICIOUS_ELF_TOKENS = (
    b"memfd_create",
    b"/dev/tcp/",
    b"LD_PRELOAD",
    b"ptrace",
    b"/dev/shm/",
    b"UPX!",
)


@dataclass
class ELFInfo:
    valid: bool
    is_64bit: bool = False
    little_endian: bool = True
    elf_type: int = 0
    machine: int = 0
    entry_point: int = 0
    program_headers_count: int = 0
    section_headers_count: int = 0
    has_rwx_segment: bool = False
    has_rwx_stack: bool = False
    interpreter: Optional[str] = None
    section_names: list[str] = field(default_factory=list)
    max_section_entropy: float = 0.0
    malformed_reason: Optional[str] = None


def parse_elf_bytes(data: bytes) -> ELFInfo:
    """Safely parse 32-bit/64-bit little/big endian ELF headers, segments, and sections."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return ELFInfo(valid=False, malformed_reason="Missing ELF magic or truncated header.")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        return ELFInfo(valid=False, malformed_reason=f"Invalid ELF class byte ({ei_class}).")
    if ei_data not in (1, 2):
        return ELFInfo(valid=False, malformed_reason=f"Invalid ELF endianness byte ({ei_data}).")

    is_64bit = ei_class == 2
    little_endian = ei_data == 1
    end_ch = "<" if little_endian else ">"

    if is_64bit and len(data) < 64:
        return ELFInfo(
            valid=False,
            is_64bit=True,
            little_endian=little_endian,
            malformed_reason="Truncated 64-bit ELF header.",
        )

    if is_64bit:
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{end_ch}HHIQQQIHHHHHH", data, 16)
    else:
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{end_ch}HHIIIIIHHHHHH", data, 16)

    if e_phnum > 128 or e_shnum > 512:
        return ELFInfo(
            valid=False,
            is_64bit=is_64bit,
            little_endian=little_endian,
            elf_type=e_type,
            machine=e_machine,
            malformed_reason=f"Abnormal ELF header table count (phnum={e_phnum}, shnum={e_shnum}).",
        )

    has_rwx_segment = False
    has_rwx_stack = False
    interpreter: Optional[str] = None

    if e_phoff > 0 and e_phnum > 0:
        min_ph = 56 if is_64bit else 32
        if e_phentsize < min_ph or e_phoff + e_phnum * e_phentsize > len(data):
            return ELFInfo(
                valid=False,
                is_64bit=is_64bit,
                little_endian=little_endian,
                elf_type=e_type,
                machine=e_machine,
                malformed_reason="ELF program header table is truncated or corrupt.",
            )
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if is_64bit:
                p_type, p_flags, p_offset, _vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
                    f"{end_ch}IIQQQQQQ", data, off
                )
            else:
                p_type, p_offset, _vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from(
                    f"{end_ch}IIIIIIII", data, off
                )
            if p_type == _PT_LOAD and (p_flags & _PF_W) and (p_flags & _PF_X):
                has_rwx_segment = True
            elif p_type == _PT_GNU_STACK and (p_flags & _PF_X):
                has_rwx_stack = True
            elif p_type == _PT_INTERP and p_filesz > 0 and p_offset + p_filesz <= len(data):
                interpreter = (
                    data[p_offset : p_offset + min(p_filesz, 256)]
                    .split(b"\x00", 1)[0]
                    .decode("ascii", errors="replace")
                )

    section_names: list[str] = []
    max_entropy = 0.0
    if e_shoff > 0 and e_shnum > 0:
        min_sh = 64 if is_64bit else 40
        if e_shentsize < min_sh or e_shoff + e_shnum * e_shentsize > len(data):
            return ELFInfo(
                valid=False,
                is_64bit=is_64bit,
                little_endian=little_endian,
                elf_type=e_type,
                machine=e_machine,
                program_headers_count=e_phnum,
                section_headers_count=e_shnum,
                malformed_reason="ELF section header table is truncated or corrupt.",
            )

        strtab = b""
        if e_shstrndx < e_shnum:
            str_off_entry = e_shoff + e_shstrndx * e_shentsize
            if is_64bit:
                st_type, st_off, st_sz = (
                    struct.unpack_from(f"{end_ch}I", data, str_off_entry + 4)[0],
                    struct.unpack_from(f"{end_ch}Q", data, str_off_entry + 24)[0],
                    struct.unpack_from(f"{end_ch}Q", data, str_off_entry + 32)[0],
                )
            else:
                st_type, st_off, st_sz = (
                    struct.unpack_from(f"{end_ch}I", data, str_off_entry + 4)[0],
                    struct.unpack_from(f"{end_ch}I", data, str_off_entry + 16)[0],
                    struct.unpack_from(f"{end_ch}I", data, str_off_entry + 20)[0],
                )
            if st_type == 3 and st_off + st_sz <= len(data) and st_sz <= 1024 * 1024:
                strtab = data[st_off : st_off + st_sz]

        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if is_64bit:
                sh_name, sh_type, _sh_flags, _addr, sh_offset, sh_size = struct.unpack_from(
                    f"{end_ch}IIQQQQ", data, off
                )
            else:
                sh_name, sh_type, _sh_flags, _addr, sh_offset, sh_size = struct.unpack_from(
                    f"{end_ch}IIIIII", data, off
                )
            if strtab and sh_name < len(strtab):
                sname = strtab[sh_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                section_names.append(sname)
            if sh_type != 8 and sh_size > 0 and sh_offset < len(data):  # skip SHT_NOBITS
                end = min(len(data), sh_offset + min(sh_size, 1024 * 1024))
                ent = shannon_entropy(data[sh_offset:end])
                if ent > max_entropy:
                    max_entropy = ent

    return ELFInfo(
        valid=True,
        is_64bit=is_64bit,
        little_endian=little_endian,
        elf_type=e_type,
        machine=e_machine,
        entry_point=e_entry,
        program_headers_count=e_phnum,
        section_headers_count=e_shnum,
        has_rwx_segment=has_rwx_segment,
        has_rwx_stack=has_rwx_stack,
        interpreter=interpreter,
        section_names=section_names,
        max_section_entropy=round(max_entropy, 2),
    )


class ELFStaticAnalyzer(BaseDetector):
    """Inspects Linux/POSIX ELF executables and shared objects for structural & behavioral traits."""

    detector_id = "sentinel.detector.elf_static"
    name = "elf_static_analyzer"
    version = "1.0.0"
    capabilities = (DetectorCapability.STATIC_ELF.value,)

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if context.file_type != "elf_binary" and not context.header.startswith(b"\x7fELF"):
            return []

        data = context.read_bytes(max_bytes=4 * 1024 * 1024)
        info = parse_elf_bytes(data)
        evidence: list[DetectionEvidence] = []

        if not info.valid:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="malformed_elf_headers",
                    category="elf_structure",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=info.malformed_reason or "Malformed ELF header.",
                    file_hash=context.sha256,
                )
            )
            return evidence

        if info.has_rwx_segment:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="elf_rwx_segment",
                    category="elf_structure",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="ELF defines a writable+executable (RWX) PT_LOAD segment.",
                    file_hash=context.sha256,
                )
            )

        if info.has_rwx_stack:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="elf_executable_stack",
                    category="elf_structure",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="ELF requests an executable PT_GNU_STACK segment.",
                    file_hash=context.sha256,
                )
            )

        if info.max_section_entropy >= 7.3:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="elf_high_entropy",
                    category="elf_entropy",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=f"ELF contains high-entropy section ({info.max_section_entropy:.2f}/8.0).",
                    file_hash=context.sha256,
                    metadata={"max_entropy": info.max_section_entropy},
                )
            )

        matched_tokens = [tok.decode("ascii") for tok in _SUSPICIOUS_ELF_TOKENS if tok in data]
        risk_signals = sum(
            [
                info.has_rwx_segment,
                info.has_rwx_stack,
                info.max_section_entropy >= 7.3,
                "UPX!" in matched_tokens,
            ]
        )

        if len(matched_tokens) >= 2 and risk_signals >= 1:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="elf_evasive_loader_cluster",
                    category="elf_behavior",
                    strength=EvidenceStrength.MODERATE,
                    description=(
                        "ELF combines memory/injection anomalies with suspicious runtime primitives: "
                        + ", ".join(matched_tokens[:4])
                    ),
                    file_hash=context.sha256,
                    metadata={"tokens": matched_tokens, "interpreter": info.interpreter},
                )
            )
        elif info.has_rwx_segment and info.has_rwx_stack and info.max_section_entropy >= 7.3:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="elf_packed_rwx_cluster",
                    category="elf_structure",
                    strength=EvidenceStrength.MODERATE,
                    description="ELF combines high entropy with RWX PT_LOAD and executable stack.",
                    file_hash=context.sha256,
                )
            )

        return evidence
