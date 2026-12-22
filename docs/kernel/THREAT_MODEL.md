# Kernel & Service Integration Threat Model

## Scope & Trust Boundaries

Sentinel separates privileges across three strict trust zones:

1. **Kernel Space (`sentinel_minifilter.sys`, Ring 0)** — Highest privilege, smallest possible code footprint. Observes bounded filesystem metadata (`IRP_MJ_CREATE` pre/post, `IRP_MJ_WRITE` pre/post, `IRP_MJ_SET_INFORMATION` pre/post, `IRP_MJ_CLEANUP` post) and enforces only bounded, cached (`SentinelMfVerdictCache`, 256 fixed non-paged slots — no Filter Manager stream contexts), finite-deadline decisions gated by independent `SentinelMfSurfacePolicy` controls and an offline kill-switch. Defaults strictly to `SENTINEL_MF_MODE_TELEMETRY_ONLY`. Never runs Python, YARA, archive extraction, or untrusted parsers.
2. **Privileged Windows Service (`SentinelService.exe`, LocalSystem)** — Bridges Filter Manager communication ports (`\SentinelFilterPort` via `FilterConnectCommunicationPort`/`FilterGetMessage`/`FilterSendMessage`) and user-mode Named Pipe IPC (`\\.\pipe\SentinelCoreIPC`) under strict SDDL ACLs (`LocalSystem` and built-in `Administrators`). Authenticates pipe/socket peers (`GetNamedPipeClientProcessId`/`CheckTokenMembership`/`SO_PEERCRED`), bounds pipe read waits (`5000 ms`), validates every message version, bounds, control characters, flag masks, and queue capacity.
3. **User-Mode Analysis Engine (`sentinel.engine`, Least Privilege)** — Performs single-descriptor snapshot reads (`O_NOFOLLOW`), all expensive inspection (`SentinelEngine`: SHA-256, YARA, static PE/script parsing, bounded ZIP inspection), verdict evaluation, Ed25519/HMAC definition verification over DNS-pinned HTTPS, AES-GCM recoverable quarantine, and `TamperGuard` self-integrity monitoring.

---

## Primary Threats & Mandatory Controls

| Threat Vector | Impact | Mandatory Control |
|---|---|---|
| **Malformed filesystem metadata / oversized path** | Kernel pool corruption, crash (BSOD) | Fixed-size bounded buffers (`SENTINEL_MAX_PATH_CHARS`), explicit length, flag-mask, and control-character validation before copying, no unbounded recursive path walks. |
| **Unauthorized IPC client / local privilege escalation** | Fake scan verdicts, policy tampering, quarantine abuse | Named Pipe DACL restricting access to `SYSTEM` and `Administrators`, `TOKEN_QUERY` + `SecurityIdentification` SID verification on Windows, `SO_PEERCRED` UID matching on POSIX, plus Filter Manager port connect-context validation. |
| **IPC message replay or downgrade attack** | Re-applying stale `allow` verdict or weak policy | Strict `protocol_version == 2`, monotonic `policy_version`, `request_id`/`correlation_id` response verification, and per-message payload length enforcement. |
| **Event queue exhaustion / pipe slot starvation** | Non-paged pool exhaustion or IPC deadlock | Fixed bounded ring buffers in driver (`512`) and service (`256`), `SENTINEL_PIPE_IO_TIMEOUT_MS` bounded pipe reads, and explicit drop counters (`overflow_drops`). |
| **Synchronous kernel wait on user-mode Python/UI** | System-wide I/O deadlock or boot hang | **Zero** indefinite waits in IRP callbacks; `SentinelPreCreate`/`SentinelPostCreate` consult only in-memory `SentinelMfVerdictCache` and fail open to `AUDIT_LOG`/`ALLOW` when disconnected or expired. |
| **TOCTOU (file replacement between event & verdict)** | Scanning benign file A while malicious file B is executed | Single-descriptor snapshot capture + `{volume_serial, file_id, size_bytes, mtime_ns}` revalidation prior to `FltCancelFileOpen` or quarantine/response actions. |
| **Reparse points, symlinks, hard links, ADS** | Escaping scan scope or targeting OS files during quarantine | Bypass pre-create deny on `FILE_OPEN_REPARSE_POINT`/`FILE_OPEN_BY_FILE_ID`, use `O_NOFOLLOW` + regular-file checks, detect NTFS ADS (`:`), and reject symlinked vault/DB/policy paths. |
| **False-positive disruption of critical OS files** | Boot failure or application outage | `telemetry_only` / `audit_only` staging before enforcement; `enforce_known_malicious_only = true`; exclude paging files/system hives/Quarantine paths. |
| **Driver / AV product conflicts (built-in Windows protection, HVCI)** | Pool corruption, deadlocks, HVCI block | WDK `/W4 /WX`, NX non-paged pool allocations (`POOL_FLAG_NON_PAGED`), Control Flow Guard, zero writable executable code pages. |
| **Signing key / definition / audit tampering** | Loading malicious driver, poisoned rules, or concealed logs | DPAPI + ACL-protected vault keys, Ed25519/HMAC manifest verification + anti-rollback, SHA-256 hash-chained `ResponseAuditLog`, and `TamperGuard` LKG auto-repair. |
