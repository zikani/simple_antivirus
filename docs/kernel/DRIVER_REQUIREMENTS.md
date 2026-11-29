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
| `IRP_MJ_CREATE` | Pre/Post | Observe file open/create (`FILE_OPEN`, `FILE_CREATE`, `FILE_OVERWRITE`, execute intent) | Post-create metadata capture only in K1; bounded policy cache lookup in K3/K4 with `<= 250 ms` deadline. |
| `IRP_MJ_SET_INFORMATION` | Post | Observe rename (`FileRenameInformation`) and disposition/delete | Emit rename correlation metadata (`correlation_id`); invalidate stale path cache entry. |
| `IRP_MJ_CLEANUP` | Post | Observe handle close after write (`FO_FILE_MODIFIED`) | Emit modified-file event for asynchronous user-mode `SentinelEngine` inspection. |

## Mandatory Kernel Boundaries

1. **No Python, YARA, JSON parsing, SQLite, or ZIP extraction in kernel space.**
2. **IRQL Discipline**: Respect `DISPATCH_LEVEL` restrictions; do not call paged routines (`PAGED_CODE()`) or `FltSendMessage` at elevated IRQL.
3. **Volume Exclusions**: Skip paging files (`FsRtlIsPagingFile`), system volume metadata (`\$Mft`, `\$LogFile`), network redirectors (configurable opt-in only), and Sentinel's own vault/DB directories to prevent recursion.
4. **Context Lifetimes**: Reference-count stream/instance contexts cleanly via `FltAllocateContext` / `FltReleaseContext` with teardown verification.
5. **Telemetry-First Rollout**: Default driver build runs in `TelemetryOnly` (`K1`) or `AuditOnly` (`K3`). Pre-execution blocking (`ControlledEnforce`, `K4`) is permitted only for verified `MALICIOUS` identities after all K0–K3 gates pass.
