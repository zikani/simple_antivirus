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

## 2. Kernel & Native Service Integration Track (K0–K5)

### Implemented Software, Protocol & Source Foundations (K0–K4)
- ✅ **Phase 0 & Kernel Architecture Docs (`docs/kernel/`)**: Threat model, driver requirements, isolated VM dev guide, IPC protocol spec, testing matrix, installation, and Safe Mode recovery runbooks.
- ✅ **Versioned Protocol Schemas (`protocol/`)**: `driver_messages.schema.json` and `policy.schema.json` enforcing `protocol_version == 1`, bounded payloads (`<= 4096`), strict IDs/paths, monotonic policy versions, `enforce_known_malicious_only == true`, and deadline bounds (`<= 250 ms`).
- ✅ **Native C Service Foundation (`native/sentinel_service/`)**: Windows SCM service host with restricted SDDL Named Pipe ACLs (`LocalSystem` + `Administrators`), fail-closed C protocol validator, bounded ring queue (`overflow_drops`), mock event emitter, and C unit test suite.
- ✅ **Telemetry-First Minifilter Source (`native/sentinel_minifilter/`)**: WDK Filter Manager C driver source (`IRP_MJ_CREATE`, `IRP_MJ_SET_INFORMATION`, `IRP_MJ_CLEANUP`) with bounded non-paged ring buffer, finite `FltSendMessage` deadline fallback, portable C contract tests, and INF template (`TBD_MICROSOFT_ASSIGNED_ALTITUDE`).
- ✅ **PyQt6-Free Python Integration Layer (`sentinel/engine/integrations/`)**: `WindowsServiceBridge`, `MockDriverEventSource`, `ProtocolValidator`, `WindowsEventCorrelator` (event coalescing, rename correlation, live disk TOCTOU identity revalidation before/after `SentinelEngine`), and `WindowsPolicyEngine` (`telemetry_only`, `audit_only`, `controlled_enforce` with finite deadline fallback).
- ✅ **Headless Kernel Pipeline & Security Tests (`tests/windows/`, `tests/integration/`)**: Verifies protocol framing/bounds rejection, unauthorized client & anti-rollback rejection, TOCTOU file replacement re-scan, deadline timeout fallback, and C contract compilation.

### Hardware / Signing Gates Requiring Isolated Windows WDK & VM Runner (Before K1–K5 Distribution)
- ⏳ **WDK Driver Compilation & Static Driver Verifier (SDV)**: Build signed test `.sys` in Visual Studio + WDK (`x64`) under `/W4 /WX`.
- ⏳ **Isolated Windows VM Lifecycle & Driver Verifier**: `fltmc load`/`unload`, service crash/disconnect recovery, sleep/resume, volume dismount, and clean baseline vs attached I/O overhead benchmarks.
- ⏳ **Microsoft Allocation & Production Attestation (K5)**: Official Microsoft Filter Manager altitude allocation (`320000–329999`), EV code signing, and WHQL attestation.

---

**Document Version**: 4.0
**Last Updated**: 2026-11-29
**Owner**: Sentinel Open-Source Contributors
**Status**: Active Development — Sentinel Core v1 + K0–K4 Software/Protocol Foundations Implemented (WDK/VM Gates Pending)
