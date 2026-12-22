# Windows Minifilter Driver Requirements

## Target Platforms & Build Configuration

- **Operating Systems**: Windows 10 (21H2+) and Windows 11 (x64; ARM64 post-x64 validation).
- **Driver Model**: Windows Filter Manager (`FltMgr`) Minifilter (`sentinel_minifilter.sys`).
- **Compiler Flags**: MSVC WDK toolset with `/W4 /WX`, `/guard:cf` (Control Flow Guard where supported), Spectre mitigation (`/Qspectre`), and Static Driver Verifier (SDV) / CodeQL clean pass.
- **Pool Hygiene**: All non-paged allocations must use `ExAllocatePool2` with `POOL_FLAG_NON_PAGED` and explicit pool tag `'ltNS'` (never legacy executable `NonPagedPool`).

## Altitude Registration Policy

- **NEVER invent or hardcode an unassigned production Filter Manager altitude.**
- Production distribution requires an official Microsoft-assigned altitude in the *FSFilter Anti-Virus* (`320000–329999`) range obtained via Microsoft Hardware Dev Center.
- The source template at `native/sentinel_minifilter/package/sentinel_minifilter.inf.in` deliberately uses `TBD_MICROSOFT_ASSIGNED_ALTITUDE` until official allocation is issued. In isolated test VMs only, an engineer may temporarily inject a non-conflicting local test altitude during packaging.

## Observed Operations (Minimal Footprint)

| IRP | Callback | Purpose | Kernel Work Limit |
|---|---|---|---|
| `IRP_MJ_CREATE` | Pre/Post | Observe file open/create (`FILE_OPEN`, `FILE_CREATE`, `FILE_OVERWRITE`, execute intent) | Post-create metadata capture only in K1; bounded `SentinelMfVerdictCache` lookup with hard allow-list (`PID <= 4`, service PID, paging files, reparse points, Sentinel paths) and `<= 250 ms` deadline. |
| `IRP_MJ_WRITE` | Pre/Post | Self-protection guard for Sentinel-owned paths (`PreWrite`) + non-zero write telemetry (`PostWrite`) | Bounded in-memory path check and non-paged ring enqueue only; `<= 250 ms` deadline, no synchronous IPC waits. |
| `IRP_MJ_SET_INFORMATION` | Pre/Post | Self-protection guard on rename/delete of Sentinel paths (`Pre`) + rename/disposition telemetry (`Post`) | Emit rename/delete metadata; invalidate stale cache entries on rename. |
| `IRP_MJ_CLEANUP` | Post | Observe handle close after write (`FO_FILE_MODIFIED`) | Emit modified-file event for asynchronous user-mode `SentinelEngine` inspection. |

## Mandatory Kernel Boundaries

1. **No Python, YARA, JSON parsing, SQLite, or ZIP extraction in kernel space.**
2. **IRQL Discipline**: Respect `DISPATCH_LEVEL` restrictions; do not call paged routines (`PAGED_CODE()`) or `FltSendMessage` at elevated IRQL.
3. **Volume Exclusions**: Skip paging files (`FsRtlIsPagingFile`), system volume metadata (`\$Mft`, `\$LogFile`), network redirectors (configurable opt-in only), and Sentinel's own vault/DB directories to prevent recursion.
4. **Context / Cache Design (KSA-2 Reconciled)**: `minifilter.c` does **not** use Filter Manager stream/instance contexts (`FltAllocateContext`/`FltReleaseContext`). Instead it uses a fixed-size, non-paged `SentinelMfVerdictCache` (256 slots) bounded by `RingLock`, policy-version epochs, explicit TTL expiry, and full invalidation on policy bump or emergency kill-switch.
5. **Independent Enforcement Surfaces & Default Safety (KSA-6 Preserved)**: Default driver build runs in `SENTINEL_MF_MODE_TELEMETRY_ONLY` with `SentinelMfSurfacePolicy.enabled_surfaces == SENTINEL_MF_SURFACE_NONE`. Registry (`SENTINEL_MF_SURFACE_REGISTRY`), file-open (`SENTINEL_MF_SURFACE_FILEOPEN`), and tamper-write (`SENTINEL_MF_SURFACE_TAMPER_WRITE`) controls are independent; rolling back file-open does not disable registry protection.

## Verified Static Audit Ledger (Section 12 — Reconciled Against `minifilter.c`)

- **Synchronization Sites (`KSA-3`)**: 26 `ExAcquireFastMutex`/`ExReleaseFastMutex` pairs (`RingLock`: 20, `PortLock`: 6). All run as single-lock leaf scopes at `APC_LEVEL` for bounded in-memory operations only (ring push/pop, counters, cache lookup/upsert, snapshot copy). Zero `FltGetFileNameInformation`, `ExAllocatePool2`, `FltSendMessage`, or pageable calls occur while any mutex is held.
- **Pool Allocations (`ExAllocatePool2`)**: 3 sites (lines 179, 254, 505), all `POOL_FLAG_NON_PAGED` with tag `'ltNS'`, null-checked on every site, and paired with `ExFreePoolWithTag` (lines 228, 293, 588).
- **Name Information Lifetimes (`KSA-4`)**: 4 `FltGetFileNameInformation` sites (lines 168, 634, 717, 801), each strictly paired with `FltReleaseFileNameInformation` on every exit path (lines 185/229, 647, 727, 814).
- **INF Altitude (`KSA-5`)**: Production distribution remains blocked until Microsoft assigns an official altitude replacing `TBD_MICROSOFT_ASSIGNED_ALTITUDE` in `native/sentinel_minifilter/package/sentinel_minifilter.inf.in`.
- **Runtime Validation Gate**: Source reconciliation and host contract tests do **not** replace Windows VM Driver Verifier, Special Pool, IRQL checking, low-resource injection, or HLK/attestation testing.
