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

---

## Data Flows & Privacy Boundaries

1. **Kernel → Service:** Bounded fixed-size metadata records only (`volume_serial`, `file_id`, path, size, mtime, PID, `create_time_100ns`, event flags). **No file contents, command lines, or credentials** cross the kernel ring.
2. **Service → Engine:** Framed Protocol v2 messages over authenticated local IPC (`\\.\pipe\SentinelCoreIPC` on Windows; owner-only Unix socket in tests). No remote telemetry or cloud upload occurs by default.
3. **Engine → Diagnostics Export:** `export_support_diagnostics()` redacts tokens, secrets, passwords, private keys, session IDs, credentials, file contents, and personal home directory paths by default, enforces `0o600` POSIX permissions, and bounds bundle size deterministically.

## Least-Privilege Permissions

- **Desktop UI / CLI:** Runs as standard user; read-only view of kernel surface controls.
- **Native Service (`SentinelService.exe`):** Runs as `LocalSystem` solely to connect to Filter Manager communication ports and manage privileged ACL-protected IPC.
- **Minifilter (`sentinel_minifilter.sys`):** Ring 0, default `telemetry_only`, zero dynamic code loading, zero Python/YARA/network access.

## Known Limitations & Platform Scope

- **Windows 10/11 x64:** Kernel minifilter, WFP callout, ELAM, and SCM service are implemented as source and C11 contract-tested, but remain **`implemented_not_validated`** until WDK compilation, EV/WHQL signing, Driver Verifier, coexistence, and Windows VM soak gates pass.
- **WSC / MVI Primary AV Registration:** Blocked on external Microsoft MVI enrollment and signed primary AV handover.
- **Linux / macOS:** User-mode scanners, YARA, archive plugins, quarantine, updater, and watched-folder monitoring only; **no kernel parity** with Windows minifilter/WFP/ELAM.

## Safe Troubleshooting & Incident Recovery

- Verify authoritative protection state via CLI (`python3 -m sentinel.cli.main protection health --json`) or authenticated REST (`/api/v1/protection/health`).
- Export a redacted support bundle before remediation changes (`export_support_diagnostics()`).
- Use the emergency disable path (`PolicyLifecycleManager.engage_emergency_disable()` or service kill-switch) to force `observe`/`telemetry_only` mode immediately without rebooting.
- For Windows boot/driver recovery, follow `docs/kernel/RECOVERY.md` (standard `fltmc unload`, Safe Mode `Start=4`, or WinRE offline hive recovery).

