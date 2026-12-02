# Sentinel Security Architecture & Tamper Resistance

## 1. Threat Model & Trust Boundaries

Sentinel enforces explicit trust separation across three operational tiers:

1. **Kernel Minifilter (`sentinel_minifilter.sys`, Ring 0)**
   - Smallest feasible kernel footprint: observes `IRP_MJ_CREATE` (`SentinelPreCreate` + `SentinelPostCreate`), `IRP_MJ_SET_INFORMATION`, and `IRP_MJ_CLEANUP`.
   - Enforces strictly bounded, cached `KNOWN_MALICIOUS` verdicts (`SENTINEL_MF_MODE_CONTROLLED_ENFORCE`) verified against `{path_hash, volume_serial, file_size_bytes, mtime_ns}` and TTL.
   - Never parses archives, runs YARA/Python, or waits indefinitely on user-mode processes; automatically fails open to `AUDIT_LOG` / `ALLOW` if the communication port disconnects or deadlines expire.

2. **Privileged Native Bridge Service (`SentinelService.exe`)**
   - Bridges Filter Manager communication port (`\SentinelFilterPort`) and user-mode Named Pipe IPC (`\\.\pipe\SentinelCoreIPC` with `D:P(A;;GA;;;SY)(A;;GA;;;BA)` SDDL ACL).
   - Verifies client identity on every connection (`GetNamedPipeClientProcessId`, `ImpersonateNamedPipeClient`, `CheckTokenMembership` for `LocalSystem`/`Administrators` on Windows; `SO_PEERCRED` peer UID verification on Linux).
   - Bounds pipe I/O waits (`SENTINEL_PIPE_IO_TIMEOUT_MS`), validates protocol framing (`magic`, `protocol_version`, control-character rejection, message-type payload sizes, flag bitmasks), and pushes versioned `SentinelPolicySnapshot` configuration to the minifilter via `FilterSendMessage`.

3. **Analysis & Remediation Engine (`sentinel.engine`)**
   - Strictly isolated from PyQt6 UI code (`sentinel.engine` never imports `PyQt6`, `sentinel.ui`, or `sentinel.core`).
   - Performs single-descriptor snapshot reads (`O_NOFOLLOW`), shared content buffering up to 16 MiB, identity re-verification against disk (`st_dev`, `st_ino`, `st_size`, `st_mtime_ns`), bounded ZIP pre-allocation and runtime extraction budgets, and tamper-evident HMAC-authenticated scan caching.

---

## 2. Protected Security Components

| Component | Protection Mechanism | Integrity Verification |
|---|---|---|
| **Quarantine Vault & Keys (`.vault.key`, `.vault.hmac.key`, `quarantine_index.db`)** | Fail-closed protected NTFS DACLs (`SE_DACL_PROTECTED`, owner SID verification, `SY`/`BA`/user only; `0o700`/`0o600` on POSIX), Windows DPAPI key wrapping, AEAD AES-256-GCM encryption | `RecoverableQuarantineService.verify_vault_security()` + per-entry `metadata_hmac` and trusted `sha256` verification prior to restore |
| **Response Audit Journal (`response_audit_log`)** | Append-ordered SHA-256 cryptographic hash chain (`prev_hash` -> `entry_hash` per action record) | `ResponseAuditLog.verify_chain()` detects row modification, truncation, deletion, or reordering |
| **Threat Definitions (`core_definitions.db` & `definitions_lkg`)** | Ed25519/HMAC manifest signature verification, anti-rollback version monotonic checks, atomic staged SQLite snapshots, connection-bound HTTPS DNS pinning & redirect/size enforcement | `TamperGuard` runs `PRAGMA quick_check` and table sanity checks; corrupt stores trigger automatic LKG restore |
| **Scan Verdict Cache (`scan_cache.db`)** | Per-row keyed HMAC (`row_hmac`) using restricted `.scan_cache.hmac.key`; caches strictly complete, `CLEAN`, snapshot-consistent scans | `ScanCache.lookup()` invalidates and refuses any tampered, corrupted, or partial row |
| **Real-Time Recovery & Health State (`realtime_recovery.db`)** | Persistent SQLite recovery jobs, bounded continuation batches with cursoring, monotonic `recovery_generation` fencing on definition reload, explicit `DEGRADED`/`ACTIVE` truth states | Coverage, failed roots, startup reconciliation status, and `tamper_issues` surfaced directly to `RealTimeProtection.get_health()` and `StatusPage` |

---

## 3. Repair & Recovery Procedures

### Automated Self-Repair (`TamperGuard` / `SentinelEngine.verify_integrity(repair=True)`)
- **Corrupted or Missing Definition Database**: If `PRAGMA quick_check` fails on `core_definitions.db` while an intact snapshot exists in `definitions_lkg/definitions.lkg.db`, `TamperGuard` calls `DefinitionUpdater.restore_last_known_good()`, clears detector caches, reloads YARA rules, and invalidates cached scan verdicts (`recover_generation += 1`).
- **Interrupted Quarantine Operations**: `reconcile_incomplete()` promotes crash-interrupted `.quar` artifacts whose integrity verifies to `VERIFIED`, cleans failed staging files safely, and reconciles `RESTORE_PENDING` records.
- **Recovery Safeguard for Unverified Vault Entries**: Tampered metadata fails closed under `restore()`. Operators requiring manual extraction of unauthenticated artifacts must invoke `restore_unverified(..., allow_unverified=True)`, which records a dedicated warning in the hash-chained audit journal.

### Tamper Alert Escalation
- Any unrepairable fault (`quarantine_vault` weak ACL/foreign owner, `audit_log` hash-chain break, symlinked policy/DB paths, or failed `definitions_store` lacking LKG) records explicit diagnostic strings into `IntegrityReport.issues`.
- When passed to `RealTimeProtection.set_tamper_issues()`, monitoring transitions immediately to `DEGRADED` status across backend telemetry and UI banners until resolved.
