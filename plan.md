# Sentinel Security Suite — Sentinel Core & Windows-First Roadmap

## Executive Summary

Sentinel Security Suite is an open-source (GPL-3.0) desktop security suite featuring a **PyQt6 desktop application (`sentinel/ui/` & `sentinel/core/`)** powered by an **independent, PyQt6-free Python scanning engine (`sentinel/engine/`)**. Sentinel is engineered **Windows-first** with **Linux (and macOS) secondary support**.

- **Current Phase**: Sentinel Core Engine Integrated (`v1.0.0`)
- **Primary Target**: Windows 10 / Windows 11 (x64)
- **Secondary Targets**: Desktop Linux (X11/Wayland + headless Xvfb/noVNC) and macOS
- **Scope Boundary**: Sentinel Core is a user-mode file inspection and monitoring engine. It is **not** a kernel-mode endpoint protection platform (no `FltMgr` minifilter, no WFP callout driver, no custom AMSI provider, and no malware detonation sandbox).

---

## 1. Sentinel Core Milestone Status (Phases 0–8)

### Completed Architecture & Milestones
- ✅ **M0 — Phase 0: Baseline & Definition Safety Cleanup (`data/signatures.json`)**
  - Audited shipped definitions; removed placeholder strings, empty-file MD5 (`d41d8...`), trivial hashes (`a`, `123456`, `test`), overly broad generic YARA rules (`Ransomware_Pattern`, weak `Shellcode_Pattern`), and benign OS process names (`svchost.exe`, `explorer.exe`, `lsass.exe`, etc.) from default threat lists.
  - Added verified EICAR artifact definition with SHA-256 (`275a021b...`) and provenance metadata; validated YARA rules with source/rationale metadata; verified zero false positives on benign regression corpus.
- ✅ **M1 — Phase 1: Standalone Engine API & Data Contracts (`sentinel/engine/`)**
  - Zero PyQt6 imports inside `sentinel/engine/` (verified by headless subprocess import test).
  - Defined `EngineConfig` (hard non-bypassable upper limits), `ScanRequest`, `ScanResult`, `FileScanResult`, `DetectionEvidence`, `ScanSummary`, `CancellationToken`, `FileOutcome`, `Verdict`, `EvidenceStrength`, pluggable `Detector` protocol, `ScanOrchestrator`, `VerdictPolicy`, and `SentinelEngine.default()`.
- ✅ **M2 — Phase 2: Native SHA-256, EICAR, File Identity & YARA (`sentinel/engine/detection/`)**
  - Streaming 64 KB SHA-256 hashing (`file_reader.py`), content/magic-byte file identification (`file_identity.py`), `HashDetector` with definition provenance and strict `test_artifact` classification for EICAR, and `YaraDetector` with isolated per-rule compilation error diagnostics.
- ✅ **M3 — Phase 3: Safe PE Static Analysis, Script Inspection & Bounded Archive Scanning**
  - Pure-Python bounds-checked PE parser (`static_analyzer.py`: section entropy, Authenticode directory check, injection API context), non-executing `ScriptStaticAnalyzer`, and hardened `ArchiveScanner` (`archive_scanner.py`) enforcing depth, expanded size, entry count, compression ratio, timeout, Zip-Slip rejection, symlink rejection, encrypted-entry `unsupported` outcomes, and isolated temp extraction cleanup.
- ✅ **M4 — Phase 4 & 5: Streaming Pipeline, Shared Persistent Cache & Recoverable Quarantine**
  - Streaming `os.scandir(follow_symlinks=False)` traversal (`traversal.py`), bounded `queue.Queue` + `ThreadPoolExecutor` (`workers.py`), persistent SQLite `ScanCache` wired to **Settings → Clear Cache**, distinct non-clean summary counters (`skipped`, `unsupported`, `inaccessible`, `error`, `cancelled`), and `RecoverableQuarantineService` (`AESGCM` encrypted `.quar` envelopes, `0o600` permissions, state machine + startup `reconcile_incomplete()`, collision-safe restore, integrity checks, and audit log).
- ✅ **M5 — Phase 6: Debounced Real-Time Protection Adapter (`sentinel/core/realtime.py`)**
  - Converted `RealTimeProtection` into a lock-free debounced event producer with write-stability wait, tracked `watchdog` watch handles (true `unschedule` on remove), bounded background `queue.Queue`, backpressure `dropped_events` + `monitoring_errors` reporting surfaced in `StatusPage`, and internal vault/DB exclusion.
- ✅ **M6 — Phase 7 & 8: Signed Definition Updates, Validation Suite & Docs**
  - Strict SHA-256 / YARA validators (`validator.py`), versioned `DefinitionStore` (`definitions.py`), Ed25519 / HMAC-SHA256 `DefinitionManifest` (`manifest.py`), and `DefinitionUpdater` (`updater.py`) with HTTPS enforcement, anti-rollback protection, atomic staging, LKG snapshots, and update history.
  - Organized engine/detection/scanning/intelligence/response/integration tests alongside desktop unit tests.

---

## 2. Known Limitations & Deferred Future Tracks

### Current User-Mode Boundaries
- User-mode Python scanner (`SentinelEngine`) inspects files on demand and via debounced filesystem notifications; it does not perform synchronous pre-execution kernel blocking.
- UI module toggles for `web_shield`, `email_guard`, `ransomware_shield`, and `behavior_shield` control configuration state and socket monitoring views rather than kernel/network interception drivers.
- Windows-specific native desktop polish (`WM_NCCALCSIZE`/`WM_NCHITTEST` Aero Snap, WinRT toast notifications, COM Windows Firewall rule enforcement, Windows Registry startup backup, `Get-DnsClientServerAddress`, Windows Service + Named Pipe IPC) remain tracked for dedicated platform hardening iterations.
- Future kernel-mode components (KMDF `FltMgr` minifilter, AMSI COM provider, WFP `fwps` callout driver, EV code signing / WHQL attestation) remain out of scope for Sentinel Core v1 and are deferred until user-mode requirements and signing/maintenance capacity are established.

---

**Document Version**: 3.0
**Last Updated**: 2026-11-29
**Owner**: Sentinel Open-Source Contributors
**Status**: Active Development — Sentinel Core v1 Integrated
