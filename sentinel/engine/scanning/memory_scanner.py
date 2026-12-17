"""Bounded, fail-closed live process memory scanner for Sentinel Core (M9 / Deep Plan §15.1)."""

from __future__ import annotations

import ctypes
import inspect
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from sentinel.engine.models import (
    CancellationToken,
    DetectionEvidence,
    EvidenceStrength,
    FileOutcome,
    FileScanResult,
    InspectionCompleteness,
    Verdict,
)
from sentinel.engine.verdict import VerdictPolicy

DEFAULT_MAX_REGIONS = 64
DEFAULT_MAX_BYTES_PER_REGION = 4 * 1024 * 1024  # 4 MiB
DEFAULT_TOTAL_MAX_BYTES = 32 * 1024 * 1024  # 32 MiB
HARD_MAX_REGIONS = 512
HARD_TOTAL_MAX_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class ProcessMemoryRegion:
    """A single bounded memory region read from a target process."""

    base_address: int
    size_bytes: int
    permissions: str
    label: str = "private"
    data: Optional[bytes] = None
    inaccessible_reason: Optional[str] = None


@dataclass(frozen=True)
class ProcessMemorySnapshot:
    """Bounded set of memory regions captured from a process."""

    pid: int
    regions: tuple[ProcessMemoryRegion, ...] = ()
    truncated_by_limits: bool = False
    inaccessible_regions: int = 0
    process_error: Optional[str] = None
    candidate_regions: int = 0
    skipped_protection_regions: int = 0
    timed_out_regions: int = 0
    create_time_100ns: Optional[int] = None
    process_image: str = ""


ProcessRegionReader = Callable[[int, int, int, int, bool], ProcessMemorySnapshot]


@dataclass(frozen=True)
class ProcessMemoryScanResult:
    """Structured process memory inspection result preserving honest completeness and coverage."""

    pid: int
    status: FileOutcome
    verdict: Verdict
    regions_scanned: int = 0
    regions_inaccessible: int = 0
    bytes_scanned: int = 0
    truncated_by_limits: bool = False
    inspection_complete: bool = True
    completeness: InspectionCompleteness = InspectionCompleteness.COMPLETE
    evidence: list[DetectionEvidence] = field(default_factory=list)
    reason: str = ""
    error_message: Optional[str] = None
    incomplete_reasons: list[str] = field(default_factory=list)
    duration_ms: float = 0.0
    create_time_100ns: Optional[int] = None
    process_image: str = "unknown"
    regions_total_candidate: int = 0
    regions_skipped_protection: int = 0
    regions_timed_out: int = 0
    coverage_ratio: float = 0.0
    cancelled: bool = False
    auto_containment_eligible: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "create_time_100ns": self.create_time_100ns,
            "process_image": self.process_image,
            "status": self.status.value,
            "verdict": self.verdict.value,
            "regions_scanned": self.regions_scanned,
            "regions_inaccessible": self.regions_inaccessible,
            "regions_total_candidate": self.regions_total_candidate,
            "regions_skipped_protection": self.regions_skipped_protection,
            "regions_timed_out": self.regions_timed_out,
            "coverage_ratio": round(self.coverage_ratio, 4),
            "cancelled": self.cancelled,
            "auto_containment_eligible": self.auto_containment_eligible,
            "bytes_scanned": self.bytes_scanned,
            "truncated_by_limits": self.truncated_by_limits,
            "inspection_complete": self.inspection_complete,
            "completeness": self.completeness.value,
            "reason": self.reason,
            "error_message": self.error_message,
            "incomplete_reasons": list(self.incomplete_reasons),
            "duration_ms": round(self.duration_ms, 3),
            "evidence": [
                {
                    "engine": ev.engine,
                    "engine_version": ev.engine_version,
                    "identifier": ev.identifier,
                    "category": ev.category,
                    "strength": ev.strength.value,
                    "description": ev.description,
                    "source": ev.source,
                }
                for ev in self.evidence
            ],
        }


def _resolve_linux_proc_image(pid: int) -> str:
    try:
        exe_link = Path(f"/proc/{pid}/exe")
        if exe_link.is_symlink() or exe_link.exists():
            return os.readlink(exe_link)[:1024]
    except OSError:
        return ""
    return ""


def _read_linux_proc_regions(
    pid: int,
    max_regions: int,
    max_bytes_per_region: int,
    total_max_bytes: int,
    include_readonly: bool,
) -> ProcessMemorySnapshot:
    maps_path = Path(f"/proc/{pid}/maps")
    mem_path = Path(f"/proc/{pid}/mem")
    proc_img = _resolve_linux_proc_image(pid)
    if not maps_path.exists():
        return ProcessMemorySnapshot(
            pid=pid,
            process_error=f"Process {pid} maps not found ({maps_path})",
            inaccessible_regions=1,
            candidate_regions=1,
            process_image=proc_img,
        )

    try:
        maps_text = maps_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ProcessMemorySnapshot(
            pid=pid,
            process_error=f"Cannot read process {pid} memory map: {exc}",
            inaccessible_regions=1,
            candidate_regions=1,
            process_image=proc_img,
        )

    total_mappings = 0
    skipped_prot = 0
    candidates: list[tuple[int, int, str, str]] = []
    for line in maps_text.splitlines():
        parts = line.split(maxsplit=5)
        if len(parts) < 2:
            continue
        addr_range = parts[0]
        perms = parts[1]
        label = parts[5].strip() if len(parts) >= 6 else "[anonymous]"
        total_mappings += 1
        if "r" not in perms:
            skipped_prot += 1
            continue
        if any(tag in label for tag in ("[vvar]", "[vdso]", "[vsyscall]", "/dev/")):
            skipped_prot += 1
            continue
        writable_or_exec = ("w" in perms) or ("x" in perms)
        if not include_readonly and not writable_or_exec:
            skipped_prot += 1
            continue
        try:
            start_s, end_s = addr_range.split("-", 1)
            start = int(start_s, 16)
            end = int(end_s, 16)
        except ValueError:
            continue
        size = end - start
        if size <= 0:
            continue
        candidates.append((start, size, perms, label))

    regions: list[ProcessMemoryRegion] = []
    inaccessible = 0
    truncated = False
    total_read = 0

    try:
        mem_fd = open(mem_path, "rb", buffering=0)
    except OSError as exc:
        return ProcessMemorySnapshot(
            pid=pid,
            process_error=f"Cannot open {mem_path} (insufficient privilege or exited): {exc}",
            inaccessible_regions=max(1, len(candidates)),
            candidate_regions=max(1, total_mappings),
            skipped_protection_regions=skipped_prot,
            process_image=proc_img,
        )

    try:
        for start, size, perms, label in candidates:
            if len(regions) >= max_regions or total_read >= total_max_bytes:
                truncated = True
                break
            read_size = min(size, max_bytes_per_region, total_max_bytes - total_read)
            if read_size < size:
                truncated = True
            try:
                mem_fd.seek(start)
                chunk = mem_fd.read(read_size)
                total_read += len(chunk)
                regions.append(
                    ProcessMemoryRegion(
                        base_address=start,
                        size_bytes=len(chunk),
                        permissions=perms,
                        label=label,
                        data=chunk,
                    )
                )
            except OSError as exc:
                inaccessible += 1
                regions.append(
                    ProcessMemoryRegion(
                        base_address=start,
                        size_bytes=read_size,
                        permissions=perms,
                        label=label,
                        data=None,
                        inaccessible_reason=str(exc),
                    )
                )
    finally:
        mem_fd.close()

    return ProcessMemorySnapshot(
        pid=pid,
        regions=tuple(regions),
        truncated_by_limits=truncated,
        inaccessible_regions=inaccessible,
        candidate_regions=max(len(candidates), total_mappings),
        skipped_protection_regions=skipped_prot,
        process_image=proc_img,
    )


def _read_windows_proc_regions(
    pid: int,
    max_regions: int,
    max_bytes_per_region: int,
    total_max_bytes: int,
    include_readonly: bool,
) -> ProcessMemorySnapshot:
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    MEM_COMMIT = 0x1000
    PAGE_NOACCESS = 0x01
    PAGE_GUARD = 0x100
    PAGE_READWRITE = 0x04
    PAGE_WRITECOPY = 0x08
    PAGE_EXECUTE_READ = 0x20
    PAGE_EXECUTE_READWRITE = 0x40
    PAGE_EXECUTE_WRITECOPY = 0x80
    interesting_protects = {
        PAGE_READWRITE,
        PAGE_WRITECOPY,
        PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE,
        PAGE_EXECUTE_WRITECOPY,
    }

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", ctypes.c_uint32),
            ("RegionSize", ctypes.c_size_t),
            ("State", ctypes.c_uint32),
            ("Protect", ctypes.c_uint32),
            ("Type", ctypes.c_uint32),
        ]

    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
    if not handle:
        err_code = ctypes.get_last_error()
        return ProcessMemorySnapshot(
            pid=pid,
            process_error=f"OpenProcess failed for PID {pid} (WinError {err_code})",
            inaccessible_regions=1,
            candidate_regions=1,
        )

    regions: list[ProcessMemoryRegion] = []
    inaccessible = 0
    skipped_prot = 0
    candidate_count = 0
    truncated = False
    total_read = 0
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    max_user_addr = 0x7FFFFFFFFFFF

    try:
        while address < max_user_addr:
            if len(regions) >= max_regions or total_read >= total_max_bytes:
                truncated = True
                break
            ret = kernel32.VirtualQueryEx(
                handle,
                ctypes.c_void_p(address),
                ctypes.byref(mbi),
                ctypes.sizeof(mbi),
            )
            if ret == 0:
                break
            region_size = int(mbi.RegionSize or 0)
            if region_size <= 0:
                break
            base_addr = int(mbi.BaseAddress or address)
            protect = int(mbi.Protect)
            state = int(mbi.State)
            if state == MEM_COMMIT:
                candidate_count += 1
            is_accessible = (
                state == MEM_COMMIT
                and not (protect & PAGE_NOACCESS)
                and not (protect & PAGE_GUARD)
                and (include_readonly or ((protect & 0xFF) in interesting_protects))
            )
            if state == MEM_COMMIT and not is_accessible:
                skipped_prot += 1
            if is_accessible:
                read_len = min(region_size, max_bytes_per_region, total_max_bytes - total_read)
                if read_len < region_size:
                    truncated = True
                buf = (ctypes.c_ubyte * read_len)()
                bytes_read = ctypes.c_size_t(0)
                ok = kernel32.ReadProcessMemory(
                    handle,
                    ctypes.c_void_p(base_addr),
                    buf,
                    read_len,
                    ctypes.byref(bytes_read),
                )
                actual = int(bytes_read.value)
                if ok and actual > 0:
                    data = bytes(buf[:actual])
                    total_read += len(data)
                    regions.append(
                        ProcessMemoryRegion(
                            base_address=base_addr,
                            size_bytes=len(data),
                            permissions=f"0x{protect:x}",
                            label=f"win32_0x{base_addr:x}",
                            data=data,
                        )
                    )
                else:
                    inaccessible += 1
                    regions.append(
                        ProcessMemoryRegion(
                            base_address=base_addr,
                            size_bytes=read_len,
                            permissions=f"0x{protect:x}",
                            label=f"win32_0x{base_addr:x}",
                            data=None,
                            inaccessible_reason="ReadProcessMemory failed",
                        )
                    )
            address = base_addr + region_size
    finally:
        kernel32.CloseHandle(handle)

    return ProcessMemorySnapshot(
        pid=pid,
        regions=tuple(regions),
        truncated_by_limits=truncated,
        inaccessible_regions=inaccessible,
        candidate_regions=max(len(regions) + inaccessible + skipped_prot, candidate_count),
        skipped_protection_regions=skipped_prot,
    )


def default_process_region_reader(
    pid: int,
    max_regions: int,
    max_bytes_per_region: int,
    total_max_bytes: int,
    include_readonly: bool,
) -> ProcessMemorySnapshot:
    """Capture bounded readable virtual memory regions from a live OS process."""
    if sys.platform == "win32":
        return _read_windows_proc_regions(
            pid, max_regions, max_bytes_per_region, total_max_bytes, include_readonly
        )
    if sys.platform.startswith("linux"):
        return _read_linux_proc_regions(
            pid, max_regions, max_bytes_per_region, total_max_bytes, include_readonly
        )
    return ProcessMemorySnapshot(
        pid=pid,
        process_error=f"Process memory reading unsupported on platform {sys.platform}",
        inaccessible_regions=1,
        candidate_regions=1,
    )


def _call_buffer_scanner(
    buffer_scanner: Callable[..., FileScanResult],
    data: bytes,
    *,
    filename: str,
    source: str,
    yara_enabled: bool,
    behavioral_enabled: bool,
    heuristic_sensitivity: str,
    detector_timeout_seconds: float,
    extra: dict[str, object],
    cancellation_token: Optional[CancellationToken],
) -> FileScanResult:
    kwargs: dict[str, object] = {
        "filename": filename,
        "source": source,
        "yara_enabled": yara_enabled,
        "behavioral_enabled": behavioral_enabled,
        "heuristic_sensitivity": heuristic_sensitivity,
        "detector_timeout_seconds": detector_timeout_seconds,
    }
    try:
        sig = inspect.signature(buffer_scanner)
        accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if accepts_kw or "extra" in sig.parameters:
            kwargs["extra"] = extra
        if accepts_kw or "cancellation_token" in sig.parameters:
            kwargs["cancellation_token"] = cancellation_token
    except (TypeError, ValueError):
        pass
    return buffer_scanner(data, **kwargs)


def scan_process_memory(
    pid: int,
    buffer_scanner: Callable[..., FileScanResult],
    *,
    max_regions: int = DEFAULT_MAX_REGIONS,
    max_bytes_per_region: int = DEFAULT_MAX_BYTES_PER_REGION,
    total_max_bytes: int = DEFAULT_TOTAL_MAX_BYTES,
    include_readonly: bool = False,
    yara_enabled: bool = True,
    behavioral_enabled: bool = True,
    heuristic_sensitivity: str = "medium",
    detector_timeout_seconds: float = 5.0,
    region_reader: Optional[ProcessRegionReader] = None,
    cancellation_token: Optional[CancellationToken] = None,
    create_time_100ns: Optional[int] = None,
    process_image: str = "",
) -> ProcessMemoryScanResult:
    """Inspect bounded process memory regions using memory-scoped Sentinel detectors."""
    t0 = time.perf_counter()
    resolved_img = process_image.strip() or "unknown"
    if int(pid) <= 0:
        return ProcessMemoryScanResult(
            pid=int(pid),
            status=FileOutcome.ERROR,
            verdict=Verdict.UNKNOWN,
            inspection_complete=False,
            completeness=InspectionCompleteness.FAILED,
            reason=f"Invalid target PID: {pid}",
            error_message=f"Invalid target PID: {pid}",
            incomplete_reasons=["invalid_pid"],
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            create_time_100ns=create_time_100ns,
            process_image=resolved_img,
        )

    if cancellation_token is not None and cancellation_token.is_cancelled:
        return ProcessMemoryScanResult(
            pid=int(pid),
            status=FileOutcome.CANCELLED,
            verdict=Verdict.UNKNOWN,
            inspection_complete=False,
            completeness=InspectionCompleteness.CANCELLED,
            reason="Process memory scan cancelled before reading regions.",
            incomplete_reasons=["cancelled_before_start"],
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            create_time_100ns=create_time_100ns,
            process_image=resolved_img,
            cancelled=True,
        )

    bounded_regions = max(1, min(HARD_MAX_REGIONS, int(max_regions)))
    bounded_per_region = max(4096, min(HARD_TOTAL_MAX_BYTES, int(max_bytes_per_region)))
    bounded_total = max(4096, min(HARD_TOTAL_MAX_BYTES, int(total_max_bytes)))

    reader = region_reader or default_process_region_reader
    snap = reader(
        int(pid),
        bounded_regions,
        bounded_per_region,
        bounded_total,
        bool(include_readonly),
    )

    eff_ct = create_time_100ns or snap.create_time_100ns
    if resolved_img == "unknown" and snap.process_image:
        resolved_img = snap.process_image

    if snap.process_error and not snap.regions:
        inacc = max(1, snap.inaccessible_regions)
        tot_cand = max(inacc + snap.skipped_protection_regions, snap.candidate_regions)
        return ProcessMemoryScanResult(
            pid=int(pid),
            status=FileOutcome.INACCESSIBLE,
            verdict=Verdict.UNKNOWN,
            regions_scanned=0,
            regions_inaccessible=inacc,
            bytes_scanned=0,
            truncated_by_limits=snap.truncated_by_limits,
            inspection_complete=False,
            completeness=InspectionCompleteness.FAILED,
            reason=snap.process_error,
            error_message=snap.process_error,
            incomplete_reasons=["process_memory_inaccessible"],
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            create_time_100ns=eff_ct,
            process_image=resolved_img,
            regions_total_candidate=tot_cand,
            regions_skipped_protection=snap.skipped_protection_regions,
            regions_timed_out=snap.timed_out_regions,
            coverage_ratio=0.0,
        )

    evidence: list[DetectionEvidence] = []
    regions_scanned = 0
    regions_inaccessible = int(snap.inaccessible_regions)
    timed_out_regions = int(snap.timed_out_regions)
    bytes_scanned = 0
    detector_errors: list[str] = []
    incomplete_reasons: list[str] = []
    cancelled_mid = False

    for idx, region in enumerate(snap.regions):
        if cancellation_token is not None and cancellation_token.is_cancelled:
            cancelled_mid = True
            incomplete_reasons.append("cancelled_during_memory_scan")
            break
        if region.data is None:
            if snap.inaccessible_regions == 0:
                regions_inaccessible += 1
            if region.inaccessible_reason:
                incomplete_reasons.append(f"region_0x{region.base_address:x}:{region.inaccessible_reason}")
            continue
        regions_scanned += 1
        bytes_scanned += len(region.data)
        res = _call_buffer_scanner(
            buffer_scanner,
            region.data,
            filename=f"pid_{pid}_0x{region.base_address:x}_{idx}.bin",
            source=f"process_memory:{pid}:{region.label}",
            yara_enabled=yara_enabled,
            behavioral_enabled=behavioral_enabled,
            heuristic_sensitivity=heuristic_sensitivity,
            detector_timeout_seconds=detector_timeout_seconds,
            extra={
                "scan_scope": "memory",
                "pid": int(pid),
                "region_perms": region.permissions,
                "region_label": region.label,
            },
            cancellation_token=cancellation_token,
        )
        if res.evidence:
            evidence.extend(res.evidence)
        if res.detector_errors:
            detector_errors.extend(res.detector_errors)
            if any("timeout" in e.lower() or "timed out" in e.lower() for e in res.detector_errors):
                timed_out_regions += 1
        if res.status == FileOutcome.CANCELLED:
            cancelled_mid = True
            incomplete_reasons.append("cancelled_during_detector_execution")
            break

    if snap.truncated_by_limits:
        incomplete_reasons.append("process_memory_bounds_reached")
    if regions_inaccessible > 0:
        incomplete_reasons.append(f"inaccessible_regions:{regions_inaccessible}")
    if timed_out_regions > 0:
        incomplete_reasons.append(f"timed_out_regions:{timed_out_regions}")
    if snap.skipped_protection_regions > 0:
        incomplete_reasons.append(f"skipped_protection_regions:{snap.skipped_protection_regions}")
    if detector_errors:
        incomplete_reasons.extend(detector_errors)

    total_candidate = max(
        snap.candidate_regions,
        regions_scanned + regions_inaccessible + snap.skipped_protection_regions,
    )
    coverage_ratio = (
        round(min(1.0, regions_scanned / max(1, total_candidate)), 4)
        if total_candidate > 0
        else 0.0
    )

    if cancelled_mid:
        return ProcessMemoryScanResult(
            pid=int(pid),
            status=FileOutcome.CANCELLED,
            verdict=Verdict.UNKNOWN,
            regions_scanned=regions_scanned,
            regions_inaccessible=regions_inaccessible,
            bytes_scanned=bytes_scanned,
            truncated_by_limits=snap.truncated_by_limits,
            inspection_complete=False,
            completeness=InspectionCompleteness.CANCELLED,
            evidence=evidence,
            reason="Process memory scan cancelled before completion.",
            error_message="; ".join(detector_errors) if detector_errors else None,
            incomplete_reasons=list(dict.fromkeys(incomplete_reasons)),
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            create_time_100ns=eff_ct,
            process_image=resolved_img,
            regions_total_candidate=total_candidate,
            regions_skipped_protection=snap.skipped_protection_regions,
            regions_timed_out=timed_out_regions,
            coverage_ratio=coverage_ratio,
            cancelled=True,
            auto_containment_eligible=False,
        )

    decision = VerdictPolicy.evaluate(evidence)
    status = decision.status
    verdict = decision.verdict
    reason = decision.reason

    incomplete = bool(
        snap.truncated_by_limits
        or regions_inaccessible > 0
        or timed_out_regions > 0
        or detector_errors
        or regions_scanned == 0
    )

    if status == FileOutcome.CLEAN:
        if regions_scanned == 0:
            status = FileOutcome.INACCESSIBLE
            verdict = Verdict.UNKNOWN
            completeness = InspectionCompleteness.FAILED
            reason = "No readable process memory regions could be inspected."
        elif incomplete:
            status = FileOutcome.ERROR if detector_errors else FileOutcome.INACCESSIBLE
            verdict = Verdict.UNKNOWN
            completeness = (
                InspectionCompleteness.FAILED
                if detector_errors and regions_scanned == 0
                else InspectionCompleteness.PARTIAL
            )
            reason = (
                f"Process memory inspection incomplete ({', '.join(incomplete_reasons[:3])}); "
                "cannot certify process memory clean."
            )
        else:
            completeness = InspectionCompleteness.COMPLETE
            reason = f"Inspected {regions_scanned} region(s) ({bytes_scanned} bytes) cleanly."
    else:
        completeness = (
            InspectionCompleteness.PARTIAL if incomplete else InspectionCompleteness.COMPLETE
        )

    has_strong_evidence = any(
        ev.strength in (EvidenceStrength.DEFINITIVE, EvidenceStrength.STRONG)
        and ev.category != "test_artifact"
        for ev in evidence
    )
    auto_containment_eligible = bool(
        verdict == Verdict.MALICIOUS
        and not incomplete
        and has_strong_evidence
        and eff_ct is not None
    )

    return ProcessMemoryScanResult(
        pid=int(pid),
        status=status,
        verdict=verdict,
        regions_scanned=regions_scanned,
        regions_inaccessible=regions_inaccessible,
        bytes_scanned=bytes_scanned,
        truncated_by_limits=snap.truncated_by_limits,
        inspection_complete=not incomplete,
        completeness=completeness,
        evidence=evidence,
        reason=reason,
        error_message="; ".join(detector_errors) if detector_errors else snap.process_error,
        incomplete_reasons=list(dict.fromkeys(incomplete_reasons)),
        duration_ms=(time.perf_counter() - t0) * 1000.0,
        create_time_100ns=eff_ct,
        process_image=resolved_img,
        regions_total_candidate=total_candidate,
        regions_skipped_protection=snap.skipped_protection_regions,
        regions_timed_out=timed_out_regions,
        coverage_ratio=coverage_ratio,
        cancelled=False,
        auto_containment_eligible=auto_containment_eligible,
    )
