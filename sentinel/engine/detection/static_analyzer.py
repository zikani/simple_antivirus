"""Safe pure-Python static PE parser, IAT/section analyzer, and anomaly inspector."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Optional

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.detection.similarity import compute_pe_imphash
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

SUSPICIOUS_API_IMPORTS = (
    b"CreateRemoteThread",
    b"WriteProcessMemory",
    b"VirtualAllocEx",
    b"NtUnmapViewOfSection",
    b"QueueUserAPC",
    b"SetWindowsHookEx",
    b"IsDebuggerPresent",
)

HIGH_RISK_INJECTION_APIS = frozenset(
    {
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "WriteProcessMemory",
        "VirtualAllocEx",
        "NtUnmapViewOfSection",
        "ZwUnmapViewOfSection",
        "SetThreadContext",
        "QueueUserAPC",
        "NtCreateThreadEx",
        "RtlCreateUserThread",
    }
)

PACKER_SECTION_PREFIXES = (
    "upx",
    ".upx",
    ".aspack",
    ".adata",
    ".nsp",
    ".themida",
    ".vmp",
    ".enigma",
    ".petite",
    ".mpress",
)

_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_WRITE = 0x80000000
_MAX_IMPORT_DLLS = 96
_MAX_IMPORT_THUNKS_PER_DLL = 512
_MAX_TOTAL_IMPORT_SYMBOLS = 2048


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
    entry_point_rva: int = 0
    entry_point_section: Optional[str] = None
    rwx_sections: list[str] = field(default_factory=list)
    virtual_expansion_sections: list[str] = field(default_factory=list)
    imported_dlls: list[str] = field(default_factory=list)
    imported_apis: list[str] = field(default_factory=list)
    imphash: str = ""
    export_dll_name: str = ""
    export_count: int = 0
    has_tls_callbacks: bool = False
    suspicious_section_names: list[str] = field(default_factory=list)
    win_cert_valid: Optional[bool] = None
    overlay_bytes: int = 0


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


def _read_cstr(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace")


def _rva_to_offset(
    rva: int,
    section_layout: list[tuple[str, int, int, int, int, int]],
    size_of_headers: int,
) -> Optional[int]:
    if rva == 0:
        return None
    if rva < size_of_headers:
        return rva
    for _name, vaddr, vsize, ptr_raw, size_raw, _chars in section_layout:
        span = max(vsize, size_raw)
        if span > 0 and vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if ptr_raw > 0 and delta < max(size_raw, vsize):
                return ptr_raw + delta
    return None


def _parse_imports(
    data: bytes,
    import_rva: int,
    is_64bit: bool,
    section_layout: list[tuple[str, int, int, int, int, int]],
    size_of_headers: int,
) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    imp_off = _rva_to_offset(import_rva, section_layout, size_of_headers)
    if imp_off is None:
        return [], [], []

    dlls: list[str] = []
    apis: list[str] = []
    pairs: list[tuple[str, str]] = []
    seen_apis: set[str] = set()
    ordinal_flag = 1 << 63 if is_64bit else 1 << 31
    thunk_size = 8 if is_64bit else 4
    thunk_fmt = "<Q" if is_64bit else "<I"

    for idx in range(_MAX_IMPORT_DLLS):
        desc_off = imp_off + idx * 20
        if desc_off + 20 > len(data):
            break
        orig_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", data, desc_off
        )
        if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break

        name_off = _rva_to_offset(name_rva, section_layout, size_of_headers)
        dll_name = ""
        if name_off is not None:
            dll_name = _read_cstr(data, name_off, 128).strip()
            if dll_name:
                dlls.append(dll_name)

        thunk_rva = orig_first_thunk or first_thunk
        thunk_off = _rva_to_offset(thunk_rva, section_layout, size_of_headers)
        if thunk_off is None:
            continue

        for t_idx in range(_MAX_IMPORT_THUNKS_PER_DLL):
            cur = thunk_off + t_idx * thunk_size
            if cur + thunk_size > len(data) or len(apis) >= _MAX_TOTAL_IMPORT_SYMBOLS:
                break
            val = struct.unpack_from(thunk_fmt, data, cur)[0]
            if val == 0:
                break
            if val & ordinal_flag:
                ord_num = val & 0xFFFF
                if dll_name:
                    pairs.append((dll_name, f"ord{ord_num}"))
                continue
            hint_off = _rva_to_offset(val & 0x7FFFFFFF, section_layout, size_of_headers)
            if hint_off is None or hint_off + 2 >= len(data):
                continue
            sym = _read_cstr(data, hint_off + 2, 160).strip()
            if sym:
                if dll_name:
                    pairs.append((dll_name, sym))
                if sym not in seen_apis:
                    seen_apis.add(sym)
                    apis.append(sym)

    return dlls, apis, pairs


def parse_pe_bytes(data: bytes) -> PEInfo:
    """Safely parse essential DOS/COFF/Optional/Section/Import PE headers with full bounds checks."""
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

    entry_rva = 0
    if opt_size >= 20:
        entry_rva = struct.unpack_from("<I", data, opt_offset + 16)[0]

    size_of_headers = 0x200
    if opt_size >= 64:
        size_of_headers = struct.unpack_from("<I", data, opt_offset + 60)[0] or 0x200

    dd_base = opt_offset + (112 if is_64bit else 96)
    num_rvas = 0
    if opt_size >= (112 if is_64bit else 96):
        raw_rvas = struct.unpack_from("<I", data, opt_offset + (108 if is_64bit else 92))[0]
        num_rvas = min(16, raw_rvas) if raw_rvas else 0

    export_rva = 0
    if (num_rvas == 0 or num_rvas > 0) and opt_size >= (dd_base - opt_offset) + 8:
        exp_va, exp_sz = struct.unpack_from("<II", data, dd_base)
        if exp_va > 0 and exp_sz >= 40:
            export_rva = exp_va

    import_rva = 0
    if (num_rvas == 0 or num_rvas > 1) and opt_size >= (dd_base - opt_offset) + 16:
        import_rva, import_sz = struct.unpack_from("<II", data, dd_base + 8)
        if import_sz == 0:
            import_rva = 0

    has_sec_dir = False
    sec_va = 0
    sec_size = 0
    if (num_rvas == 0 or num_rvas > 4) and opt_size >= (dd_base - opt_offset) + 40:
        sec_va, sec_size = struct.unpack_from("<II", data, dd_base + 32)
        has_sec_dir = sec_va > 0 and sec_size >= 8

    tls_rva = 0
    if (num_rvas == 0 or num_rvas > 9) and opt_size >= (dd_base - opt_offset) + 80:
        tls_va, tls_sz = struct.unpack_from("<II", data, dd_base + 72)
        if tls_va > 0 and tls_sz > 0:
            tls_rva = tls_va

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
    section_layout: list[tuple[str, int, int, int, int, int]] = []
    rwx_sections: list[str] = []
    virtual_expansion_sections: list[str] = []
    suspicious_section_names: list[str] = []
    entry_point_section: Optional[str] = None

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

        vsize, vaddr, size_raw, ptr_raw = struct.unpack_from("<IIII", data, entry_off + 8)
        chars = struct.unpack_from("<I", data, entry_off + 36)[0]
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

        section_layout.append((sec_name, vaddr, vsize, ptr_raw, size_raw, chars))
        if (chars & _IMAGE_SCN_MEM_WRITE) and (chars & _IMAGE_SCN_MEM_EXECUTE):
            rwx_sections.append(sec_name or f"sec_{idx}")
        if (size_raw == 0 and vsize > 65536) or (size_raw > 0 and vsize > max(size_raw * 6, 262144)):
            virtual_expansion_sections.append(sec_name or f"sec_{idx}")
        low_sec = sec_name.lower().strip()
        if low_sec and any(low_sec.startswith(p) for p in PACKER_SECTION_PREFIXES):
            suspicious_section_names.append(sec_name)
        if entry_rva and vaddr <= entry_rva < vaddr + max(vsize, size_raw, 1):
            entry_point_section = sec_name

    imported_dlls: list[str] = []
    imported_apis: list[str] = []
    import_pairs: list[tuple[str, str]] = []
    if import_rva > 0:
        imported_dlls, imported_apis, import_pairs = _parse_imports(
            data, import_rva, is_64bit, section_layout, size_of_headers
        )
    imphash = compute_pe_imphash(import_pairs)

    export_dll_name = ""
    export_count = 0
    if export_rva > 0:
        exp_off = _rva_to_offset(export_rva, section_layout, size_of_headers)
        if exp_off is not None and exp_off + 40 <= len(data):
            exp_name_rva = struct.unpack_from("<I", data, exp_off + 12)[0]
            export_count = struct.unpack_from("<I", data, exp_off + 20)[0]
            exp_name_off = _rva_to_offset(exp_name_rva, section_layout, size_of_headers)
            if exp_name_off is not None:
                export_dll_name = _read_cstr(data, exp_name_off, 128).strip()

    win_cert_valid: Optional[bool] = None
    if has_sec_dir:
        # Security directory holds a file offset (not RVA) pointing to WIN_CERTIFICATE
        if sec_va >= len(data) or sec_va + 8 > len(data):
            win_cert_valid = False
        else:
            cert_len, cert_rev, cert_type = struct.unpack_from("<IHH", data, sec_va)
            win_cert_valid = (
                cert_len >= 8
                and cert_len <= sec_size
                and sec_va + cert_len <= len(data)
                and cert_rev in (0x0100, 0x0200)
                and cert_type in (0x0001, 0x0002, 0x0003, 0x0004)
            )

    last_raw_end = max([size_of_headers] + [end for _start, end in raw_ranges])
    if has_sec_dir and sec_va >= last_raw_end and sec_va + sec_size <= len(data):
        last_raw_end = max(last_raw_end, sec_va + sec_size)
    overlay_bytes = max(0, len(data) - last_raw_end)

    has_tls_callbacks = False
    if tls_rva > 0:
        tls_off = _rva_to_offset(tls_rva, section_layout, size_of_headers)
        cb_field_offset = 24 if is_64bit else 12
        cb_fmt = "<Q" if is_64bit else "<I"
        cb_size = 8 if is_64bit else 4
        if tls_off is not None and tls_off + cb_field_offset + cb_size <= len(data):
            cb_va = struct.unpack_from(cb_fmt, data, tls_off + cb_field_offset)[0]
            has_tls_callbacks = cb_va != 0

    return PEInfo(
        valid=True,
        machine=machine,
        is_64bit=is_64bit,
        section_count=section_count,
        has_security_directory=has_sec_dir,
        section_names=names,
        max_section_entropy=round(max_entropy, 2),
        entry_point_rva=entry_rva,
        entry_point_section=entry_point_section,
        rwx_sections=rwx_sections,
        virtual_expansion_sections=virtual_expansion_sections,
        imported_dlls=imported_dlls,
        imported_apis=imported_apis,
        imphash=imphash,
        export_dll_name=export_dll_name,
        export_count=export_count,
        has_tls_callbacks=has_tls_callbacks,
        suspicious_section_names=suspicious_section_names,
        win_cert_valid=win_cert_valid,
        overlay_bytes=overlay_bytes,
    )


class PEStaticAnalyzer(BaseDetector):
    """
    Inspects Windows PE structure, section permissions/entropy, true IAT imports,
    TLS callbacks, Authenticode signature presence, and packer anomalies.
    """

    detector_id = "sentinel.detector.pe_static"
    name = "pe_static_analyzer"
    version = "1.2.0"
    capabilities = (DetectorCapability.STATIC_PE.value,)

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if context.file_type not in ("pe_executable", "mz_binary") and not (
            context.header.startswith(b"MZ")
        ):
            return []

        data = context.read_bytes(max_bytes=4 * 1024 * 1024)
        info = parse_pe_bytes(data)
        evidence: list[DetectionEvidence] = []

        if not info.valid:
            if context.header.startswith(b"MZ"):
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        identifier="malformed_pe_headers",
                        category="pe_structure",
                        strength=EvidenceStrength.WEAK_CONTEXT,
                        description=info.malformed_reason or "Malformed PE header.",
                        file_hash=context.sha256,
                    )
                )
            return evidence

        if info.imphash:
            context.extra["pe_imphash"] = info.imphash

        if not info.has_security_directory:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_unsigned",
                    category="pe_signature",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="PE executable does not carry an Authenticode security directory.",
                    file_hash=context.sha256,
                )
            )
        elif info.win_cert_valid is False:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_malformed_authenticode",
                    category="pe_signature",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="PE Authenticode security directory points to malformed or truncated WIN_CERTIFICATE.",
                    file_hash=context.sha256,
                )
            )
        elif info.has_security_directory and info.win_cert_valid is True:
            from sentinel.engine.detection.authenticode import verify_authenticode_file

            auth_res = verify_authenticode_file(context.path, pe_bytes=data)
            if auth_res.signer_subject:
                context.extra["authenticode_signer"] = auth_res.signer_subject
            if auth_res.platform_checked and auth_res.chain_verified is False:
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        identifier="pe_authenticode_untrusted",
                        category="pe_signature",
                        strength=EvidenceStrength.WEAK_CONTEXT,
                        description=f"Windows WinVerifyTrust rejected Authenticode chain ({auth_res.trust_status}).",
                        file_hash=context.sha256,
                        metadata=auth_res.to_dict(),
                    )
                )

        if info.overlay_bytes >= 1024 * 1024 and not info.has_security_directory:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_large_unsigned_overlay",
                    category="pe_structure",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=f"Unsigned PE carries large trailing overlay ({info.overlay_bytes} bytes).",
                    file_hash=context.sha256,
                    metadata={"overlay_bytes": info.overlay_bytes},
                )
            )

        if info.rwx_sections:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_rwx_section",
                    category="pe_structure",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=(
                        "PE contains writable+executable (RWX) section(s): "
                        + ", ".join(info.rwx_sections[:4])
                    ),
                    file_hash=context.sha256,
                    metadata={"rwx_sections": info.rwx_sections},
                )
            )

        if info.suspicious_section_names or info.virtual_expansion_sections:
            detail_parts = []
            if info.suspicious_section_names:
                detail_parts.append("packer sections=" + ",".join(info.suspicious_section_names))
            if info.virtual_expansion_sections:
                detail_parts.append("virtual expansion=" + ",".join(info.virtual_expansion_sections))
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_packer_layout",
                    category="pe_packer",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=f"PE section layout suggests packing ({'; '.join(detail_parts)}).",
                    file_hash=context.sha256,
                    metadata={
                        "packer_sections": info.suspicious_section_names,
                        "virtual_expansion": info.virtual_expansion_sections,
                    },
                )
            )

        if info.has_tls_callbacks:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_tls_callbacks",
                    category="pe_structure",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="PE defines TLS callbacks executed before entry point.",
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

        iat_high_risk = [api for api in info.imported_apis if api in HIGH_RISK_INJECTION_APIS]
        raw_matched = [
            api.decode("ascii") for api in SUSPICIOUS_API_IMPORTS if api in data
        ]
        combined_apis = list(dict.fromkeys([*iat_high_risk, *raw_matched]))

        anomaly_signals = sum(
            [
                bool(info.rwx_sections),
                bool(info.suspicious_section_names or info.virtual_expansion_sections),
                bool(info.has_tls_callbacks),
                info.max_section_entropy >= 7.3,
            ]
        )

        if len(iat_high_risk) >= 3 or (len(combined_apis) >= 3 and anomaly_signals >= 1):
            strength = (
                EvidenceStrength.MODERATE
                if (not info.has_security_directory and (len(iat_high_risk) >= 3 or anomaly_signals >= 1))
                else EvidenceStrength.WEAK_CONTEXT
            )
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_injection_api_cluster",
                    category="pe_imports",
                    strength=strength,
                    description=(
                        f"PE imports/references process manipulation APIs: {', '.join(combined_apis[:5])}"
                    ),
                    file_hash=context.sha256,
                    metadata={
                        "apis": combined_apis,
                        "iat_dlls": info.imported_dlls[:16],
                        "iat_high_risk": iat_high_risk,
                    },
                )
            )
        elif not info.has_security_directory and anomaly_signals >= 3:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pe_packed_anomalous_cluster",
                    category="pe_packer",
                    strength=EvidenceStrength.MODERATE,
                    description=(
                        "Unsigned PE combines multiple loader evasion traits "
                        "(RWX/packer sections, high entropy, and TLS/layout anomalies)."
                    ),
                    file_hash=context.sha256,
                    metadata={
                        "rwx_sections": info.rwx_sections,
                        "max_entropy": info.max_section_entropy,
                        "tls": info.has_tls_callbacks,
                    },
                )
            )

        return evidence
