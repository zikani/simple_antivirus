# Kernel & Service Integration Threat Model

## Scope & Trust Boundaries

Sentinel separates privileges across three strict trust zones:

1. **Kernel Space (`sentinel_minifilter.sys`, Ring 0)** — Highest privilege, smallest possible code footprint. Observes bounded filesystem metadata (`IRP_MJ_CREATE`, `IRP_MJ_SET_INFORMATION`, `IRP_MJ_CLEANUP`) and enforces only bounded, cached, finite-deadline decisions. Never runs Python, YARA, archive extraction, or untrusted parsers.
2. **Privileged Windows Service (`SentinelService.exe`, LocalSystem)** — Bridges Filter Manager communication ports (`\SentinelFilterPort`) and user-mode Named Pipe IPC (`\\.\pipe\SentinelCoreIPC`) under strict SDDL ACLs (`LocalSystem` and built-in `Administrators`). Validates every message version, bounds, enum, and queue capacity.
3. **User-Mode Analysis Engine (`sentinel.engine`, Least Privilege)** — Performs all expensive inspection (`SentinelEngine`: SHA-256, YARA, static PE/script parsing, bounded ZIP inspection), verdict evaluation, definition verification, and AES-GCM recoverable quarantine.

---

## Primary Threats & Mandatory Controls

| Threat Vector | Impact | Mandatory Control |
|---|---|---|
| **Malformed filesystem metadata / oversized path** | Kernel pool corruption, crash (BSOD) | Fixed-size bounded buffers (`SENTINEL_MAX_PATH_CHARS`), explicit length validation before copying, no unbounded recursive path walks. |
| **Unauthorized IPC client / local privilege escalation** | Fake scan verdicts, policy tampering, quarantine abuse | Named Pipe DACL restricting access to `SYSTEM` and `Administrators`; Filter Manager port security descriptor enforcing admin/system connection only. |
| **IPC message replay or downgrade attack** | Re-applying stale `allow` verdict or weak policy | Strict `protocol_version == 1`, monotonic `policy_version`, `request_id`/`correlation_id` tracking, and schema digest validation. |
| **Event queue exhaustion / I/O flood** | Non-paged pool exhaustion or system hang | Fixed bounded ring buffers in driver and service; explicit drop/overflow counters (`overflow_drops`); never allocate unbounded memory per IRP. |
| **Synchronous kernel wait on user-mode Python/UI** | System-wide I/O deadlock or boot hang | **Zero** indefinite waits in callbacks; finite `decision_deadline_ms` (`<= 250 ms`, default `75 ms`) with fail-safe `allow_and_log` / `audit_and_queue` fallback. |
| **TOCTOU (file replacement between event & verdict)** | Scanning benign file A while malicious file B is executed | Record `{volume_serial, file_id, size_bytes, mtime_ns}` at event time and revalidate on disk before scanning or applying any policy/response. |
| **Reparse points, symlinks, hard links, ADS** | Escaping scan scope or targeting OS files during quarantine | Detect `FILE_ATTRIBUTE_REPARSE_POINT` and NTFS Alternate Data Streams (`:`), avoid blind symlink traversal (`follow_symlinks=False`), inspect stream identity safely. |
| **False-positive disruption of critical OS files** | Boot failure or application outage | `telemetry_only` / `audit_only` staging before enforcement; `enforce_known_malicious_only = true`; exclude paging/system hives/Quarantine paths; unknown executables never classified malicious solely by obscurity. |
| **Driver / AV product conflicts (Defender, HVCI)** | Pool corruption, deadlocks, HVCI block | WDK `/W4 /WX`, NX non-paged pool allocations (`POOL_FLAG_NON_PAGED`), zero writable executable code pages, explicit compatibility testing with Microsoft Defender active. |
| **Signing key / definition tampering** | Loading malicious driver or poisoned rules | Never commit `.pfx`/private keys; require Ed25519/HMAC manifest verification + anti-rollback before applying policy or definitions. |
