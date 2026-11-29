# Architecture Documentation

This document outlines the architecture and design patterns behind **Sentinel Security Suite** and **Sentinel Core (`sentinel/engine/`)**.

## Overview

Sentinel separates its **PyQt6-independent scanning engine (`sentinel/engine/`)** cleanly from the **desktop application layer (`sentinel/core/` & `sentinel/ui/`)**:

1. **Sentinel Core Engine (`sentinel/engine/`)** — Zero PyQt6 dependencies. Owns scan orchestration, streaming file traversal, bounded worker execution, hardened ZIP inspection, SHA-256 + YARA + PE/script static detectors, explainable `VerdictPolicy`, signed definition updates, persistent content-hash `ScanCache`, and AES-GCM encrypted recoverable quarantine.
2. **Desktop Service & Adapter Layer (`sentinel/core/`)** — PyQt6 `QThread` / `QObject` adapters (`ScanEngine`, `RealTimeProtection`, `ScanScheduler`, `QuarantineManager`), compatibility facades (`SignatureChecker`, `SignatureDatabase`), host telemetry (`PerformanceMonitor`), and settings (`SettingsStore`).
3. **Presentation Layer (`sentinel/ui/`)** — Framed `MainWindow` with an animated collapsible sidebar, system tray integration, shared custom widgets, and eight functional pages.

> **Important Scope Boundary**: Sentinel Core is a user-mode Python scanning engine and desktop inspector. It does **not** include kernel-mode filesystem minifilters (`FltMgr`), Windows Filtering Platform (`fwps`) callout drivers, AMSI COM providers, or dynamic detonation sandboxes.

```
┌────────────────────────────────────────────────────────────────────┐
│                        Presentation Layer                          │
│  MainWindow (Framed Window, Animated Sidebar, System Tray)         │
│  Pages: Status • Scans • Quarantine • Firewall • Performance •     │
│         Privacy • Network / VPN • Settings (General & Advanced)    │
└────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                  Desktop Adapters (sentinel/core/)                 │
│  ScanEngine (QThread)   RealTimeProtection (debounced event queue) │
│  QuarantineManager      SignatureChecker (compat)   ScanScheduler  │
└────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌────────────────────────────────────────────────────────────────────┐
│               Sentinel Core Engine (sentinel/engine/)              │
│                        (Zero PyQt6 Imports)                        │
│  api.py (SentinelEngine) ──► orchestrator.py ──► verdict.py        │
│  ├── detection/: HashDetector • YaraDetector • PEStaticAnalyzer    │
│  │               ScriptStaticAnalyzer • Heuristic • Signature      │
│  ├── scanning/:  streaming os.scandir • workers • ArchiveScanner   │
│  │               file_identity • ScanCache (SQLite)                │
│  ├── intelligence/: DefinitionStore • DefinitionManifest • Updater │
│  └── response/:  RecoverableQuarantineService • Recovery • Audit   │
└────────────────────────────────────────────────────────────────────┘
```

---

## 1. Sentinel Core Engine (`sentinel/engine/`)

### Strict Dependency Direction
- **`sentinel/engine/` MUST NOT import `PyQt6` or `sentinel/ui/`**.
- The engine can run headlessly in CLI scripts, automated tests, or background services and communicates progress via plain Python callbacks (`ProgressCallback` receiving `ScanProgress`).

### Core Data Contracts (`sentinel/engine/models.py`, `config.py`)
- `ScanRequest`: Encapsulates targets, `ScanProfile`, enforced safety ceilings (`MAX_FILE_SIZE_MB_CEILING = 512`, `MAX_WORKERS_CEILING = 8`, `MAX_ARCHIVE_DEPTH_CEILING = 5`, `MAX_ARCHIVE_EXPANDED_BYTES_CEILING = 256 MB`, `MAX_ARCHIVE_ENTRIES_CEILING = 1000`, `MAX_COMPRESSION_RATIO_CEILING = 100`), exclusions, detector toggles, and `CancellationToken`.
- `FileOutcome`: `clean`, `suspicious`, `malicious`, `test_artifact`, `skipped`, `unsupported`, `inaccessible`, `error`, `cancelled`. Skipped, inaccessible, unsupported, error, and cancelled files are tracked separately in `ScanSummary` and are **never** counted as `clean`.
- `DetectionEvidence`: Records `engine`, `engine_version`, `identifier`, `category`, qualitative `EvidenceStrength` (`weak_context`, `moderate`, `strong`, `definitive`), `description`, `file_hash`, `source`, and `definition_version`.

### Verdict Policy (`sentinel/engine/verdict.py`)
- Explicit, versioned (`POLICY_VERSION = "1.0.0"`), and non-double-counting.
- EICAR test artifacts classify strictly as `TEST_ARTIFACT` (never a real malware family or auto-quarantined).
- Verified SHA-256 definitions or strong validated malware YARA rules yield `MALICIOUS`.
- Weak contextual signals (extension, filename, drop-folder heuristics, unsigned PE status) alone never produce `MALICIOUS` or authorize automatic quarantine.

### Scanning Pipeline (`sentinel/engine/scanning/`)
- **`traversal.py`**: Streaming iterative `os.scandir(follow_symlinks=False)` generator keeping discovery memory O(depth).
- **`workers.py`**: Bounded `queue.Queue` + `ThreadPoolExecutor(max_workers=...)` supporting cooperative `CancellationToken`.
- **`archive_scanner.py`**: Hardened ZIP inspection enforcing depth, expanded byte budget, entry count, compression ratio, timeout, Zip-Slip traversal rejection, symlink rejection, encrypted-entry `unsupported` reporting, and per-entry isolated temporary extraction cleanup.
- **`cache.py`**: Shared SQLite `ScanCache` keyed by `(path, size_bytes, mtime_ns, sha256, engine_version, definition_version, policy_sig)`. Never caches errors or inaccessible files as clean; wired directly to **Settings → Clear Cache**.

### Intelligence & Recoverable Quarantine
- **`intelligence/`**: Enforces 64-character lowercase SHA-256 validation (rejecting empty/trivial hashes), isolated YARA rule syntax validation, Ed25519 / HMAC-SHA256 signed manifests (`DefinitionManifest`), HTTPS remote transport validation, anti-rollback version comparison, atomic temp-DB staging, and last-known-good (`definitions_lkg`) rollback recovery.
- **`response/`**: `RecoverableQuarantineService` implements a journaled state machine (`pending` → `stored` → `verified` → `restore_pending` → `restored` / `deleted` / `failed`), AES-GCM authenticated encryption in opaque `.quar` files (`0o600` POSIX permissions), pre/post SHA-256 checks, collision-safe `restore()`, explicit confirmation for deletion, structured `ResponseAuditLog`, and startup `reconcile_incomplete()`.

---

## 2. Desktop Application Layer (`sentinel/core/` & `sentinel/ui/`)

- **`ScanEngine` (`sentinel/core/scanner.py`)**: `QThread` adapter translating `ScanType` into `ScanRequest` and forwarding `SentinelEngine` results via `Qt.ConnectionType.QueuedConnection` signals.
- **`RealTimeProtection` (`sentinel/core/realtime.py`)**: `watchdog` event producer with per-path debouncing, write-stability wait, tracked watch handles (`unschedule` on remove), bounded background `queue.Queue`, self-exclusion for `quarantine/` and SQLite files, and monitoring error telemetry.
- **`QuarantineManager` (`sentinel/core/quarantine.py`)**: Compatibility adapter delegating vault isolation/restore/delete to `RecoverableQuarantineService` while synchronizing `sentinel.db` records and rolling back cleanly on DB failure.
- **`MainWindow` & Pages (`sentinel/ui/`)**: Framed PyQt6 desktop interface with animated sidebar, `StatusRing`, `ToggleSwitch`, system tray, and Settings wired cleanly to the shared `ScanCache`.

---

## 3. Windows Service & Kernel Integration Architecture (`native/`, `protocol/`, `sentinel/engine/integrations/`)

Sentinel implements the staged K0–K4 software, protocol, and driver-source foundations without moving Python, YARA, or complex parsing into Ring 0:

1. **Telemetry-First Minifilter (`native/sentinel_minifilter/`)**: WDK C driver source (`IRP_MJ_CREATE`, `IRP_MJ_SET_INFORMATION`, `IRP_MJ_CLEANUP`) collecting bounded metadata into a fixed non-paged ring buffer (`512` entries) with finite `FltSendMessage` deadline fallback (`<= 250 ms`). Production `.sys` compilation and WHQL signing require a dedicated Windows WDK/VM runner (`docs/kernel/DEVELOPMENT_ENVIRONMENT.md`).
2. **Privileged Native Service (`native/sentinel_service/`)**: Windows SCM host with restricted SDDL Named Pipe DACLs (`LocalSystem` + `Administrators`), fail-closed binary/JSON protocol validation (`SENTINEL_PROTO_VERSION = 1`), bounded queue (`256` entries, explicit `overflow_drops`), health snapshot reporting, and deterministic mock event generation.
3. **Engine Integration Adapters (`sentinel/engine/integrations/`)**: PyQt6-free `WindowsServiceBridge`, `MockDriverEventSource`, `WindowsEventCorrelator`, and `WindowsPolicyEngine`. Enforces event coalescing, live disk TOCTOU identity revalidation before/after `SentinelEngine.scan_file()`, and staged policy enforcement (`telemetry_only`, `audit_only`, `controlled_enforce` limited strictly to verified `MALICIOUS` verdicts).

