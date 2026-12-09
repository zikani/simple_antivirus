# Sentinel Security Suite — Sentinel Core, Endpoint Expansion & Windows Defender Parity Roadmap

## Executive Summary

Sentinel Security Suite is an open-source (GPL-3.0) desktop and endpoint security suite featuring a **PyQt6 desktop application (`sentinel/ui/` & `sentinel/core/`)**, an **independent PyQt6-free Python scanning engine (`sentinel/engine/`)**, **headless CLI & loopback REST daemon (`sentinel/cli/`, `sentinel/service/`)**, and **native Windows service/minifilter foundations (`native/`)**. Sentinel is engineered **Windows-first** with **Linux (and macOS) secondary support**.

- **Current Release Baseline**: `v1.3.3` App / `v1.3.4` Definitions DB (`59,892` verified SHA-256 definitions, `515` curated YARA rules, `433` contextual indicators, `10` static/ClamAV/heuristic/similarity detectors, async batch `mmap` worker pipeline, `USBMassStorageDaemon`, AV self-protection, Nuitka + Inno Setup 6 installer, CycloneDX 1.5 SBOM)
- **Next Target Track**: `v1.4.0 – v2.0.0` (Signed WDK Kernel Enforcement & Microsoft WHQL / HLK Attestation)
- **Primary Target**: Windows 10 / Windows 11 (x64; ARM64 post-x64 validation)
- **Secondary Targets**: Desktop Linux (X11/Wayland + headless Xvfb/noVNC) and macOS
- **Truthful Scope Boundary**: `v1.3.3` + `v1.3.4` DB delivers production user-mode inspection, USB auto-scan + BadUSB guard, 3.14x threat definitions + ClamAV/KicomAV format coverage, async batch `mmap` file processing, PBKDF2/SDDL self-protection, and K1–K5 user-mode/native C contract bridges (`AMSIScanBridge`, `WFPNetworkMonitorBridge`, `ProcessObProtectionGuard`, `ELAMBootStatusVerifier`). Live Windows `.sys` WDK Driver Verifier, HLK VM certification, COM AMSI registration, PPL launch, and Microsoft WHQL signing attestation remain gated behind Windows WDK/HLK runners.

---

## 1. Completed Baseline (Phases 0–11, `v1.0.0` → `v1.3.3`)

- ✅ **M0 — Phase 0: Baseline & Definition Safety Cleanup (`data/signatures.json`)**
  - Audited shipped definitions; eliminated placeholder tokens, trivial hashes, overly broad generic YARA rules, and benign OS process names; verified zero false positives on benign regression corpus.
- ✅ **M1 — Phase 1: Standalone Engine API & Detector Contracts (`sentinel/engine/`)**
  - Strictly PyQt6-free scanning engine (`EngineConfig` hard safety ceilings, `ScanRequest`, `ScanResult`, `DetectionEvidence`, `ProtectionHealth` state machine, deterministic `VerdictPolicy`, thread-safe detector registry/telemetry).
- ✅ **M2 — Phase 2: Native SHA-256, EICAR, File Identity & YARA (`sentinel/engine/detection/`)**
  - Streaming 64 KB SHA-256 matching, magic-byte file identity, `HashDetector` (`test_artifact` classification for EICAR), and isolated `YaraDetector` with per-rule hit counters and slow-rule latency tracking.
- ✅ **M3 — Phase 3: Static PE/ELF/Document/Script, Similarity & Bounded Archive Stack**
  - Bounds-checked PE parser (Authenticode `WIN_CERTIFICATE` validation, section RWX/entropy, IAT APIs, export table, overlay size), `SimilarityDetector` (PE ImpHash + bounded rolling fuzzy digest, strictly `WEAK_CONTEXT`), ELF/Document/Script analyzers, and unified plugin `ArchiveScanner` (`ZIP`, `7z`, `RAR4/5`, `TAR/GZIP/XZ/BZ2`, `CAB`, `APK`, `OOXML/OLE2`, `OneNote`, `PyInstaller`) with shared recursive `ResourceBudget`.
- ✅ **M4 — Phase 4 & 5: Streaming Pipeline, Shared Cache & Recoverable Quarantine**
  - Iterative `os.scandir(follow_symlinks=False)` traversal, bounded `queue.Queue` + `ThreadPoolExecutor`, SQLite `ScanCache`, and `RecoverableQuarantineService` (`AESGCM` `.quar` vaults, crash reconciliation, collision-safe restore, hash-chained audit logs).
- ✅ **M5 — Phase 6: Debounced Real-Time Protection, CLI & Local REST Daemon**
  - Lock-free debounced `watchdog` monitor with persistent lost-event recovery (`PersistentRecoveryStore`), plus zero-PyQt6 `sentinel.cli` (`version`, `status`, `scan`, `update --verify-only`, `quarantine`) and Bearer-authenticated `sentinel.service` daemon.
- ✅ **M6 — Phase 7–9: Signed Intelligence Updates & Packaging**
  - Ed25519 key rotation/revocation, `--verify-only` manifest validation, Nuitka + Inno Setup 6 installer/uninstaller wizard, and CI CycloneDX 1.5 SBOM generation.
- ✅ **M7 — USB & Removable Media Protection (`v1.3.3`)**
  - Added cross-platform `USBMassStorageDaemon` (`sentinel/engine/scanning/usb_monitor.py`), composite HID BadUSB alerting, `RealTimeProtection` wiring, CLI `sentinel usb`, and REST `/api/v1/usb/*` endpoints.
- ✅ **M8 — Expanded Threat Definitions (`v1.3.4` DB: `59,892` SHA-256 / `515` YARA / `433` Contextual) & ClamAV/KicomAV Parity**
  - Expanded verified corpus (`3.14x` hashes over `19,069` seed / `3.20x` YARA over `161` seed) across URLhaus, MalwareBazaar, SophosLabs IoCs, ESET malware-ioc, Unit42, Nextron signature-base, AmnestyTech, StrangerealIntel, and Botvrij.eu; implemented `ClamAVDetector` + `.hdb`/`.hsb`/`.ndb`/`.ldb`/`.fp`/`.cvd` importer; and added `CHM`, `MSI`, `DEB`, `RPM`, `ARJ`, `LZH`, `ALZ`, `EGG`, `ACE`, `NSIS`, `Inno`, and PE SFX archive plugins.
- ✅ **M9 — Async Batch `mmap` Engine & Memory Optimization (`v1.3.3`)**
  - Eliminated CI `MemoryError` via shared immutable baseline/YARA caches and chunked SBOM hashing; added decoupled async I/O+CPU batch pipeline (`run_async_batch_pipeline`), single-pass `mmap` snapshots, magic-byte detector gating, and `scan_buffer()`.
- 🔧 **M10 & M11 — Defender-Parity K1–K5 Bridges & AV Self-Protection (`v1.3.3` Software Validated; WDK/WHQL Pending)**
  - Added `TamperProtectionLock`, Defender-hardened SDDL ACLs, `SentinelRuntimeIntegrityManifest`, `ServiceWatchdogMonitor`, `AMSIScanBridge`, `WFPNetworkMonitorBridge`, `ProcessObProtectionGuard`, `ELAMBootStatusVerifier`, and native C K1–K5 protocol contracts; kernel `.sys` Driver Verifier / HLK / WHQL signing remain gated on Windows WDK/HLK runners.

---

## 2. Expansion Roadmap (`v1.4.0 – v2.0.0`)

### M7 — USB & Removable Media Protection (Cross-Platform, Windows-First)
- **Hotplug Detection & Device Telemetry**:
  - Windows: `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL` / `DBT_DEVICEREMOVECOMPLETE`) + `GetDriveTypeW` (`DRIVE_REMOVABLE` / `DRIVE_CDROM`) + SetupAPI USB Mass Storage & HID device descriptor enumeration (`VID`, `PID`, serial, bus type).
  - Linux / macOS: `udev` / `/sys/block/*/removable` / `/run/media` mount watcher and `DiskArbitration` / `/Volumes` observer.
- **Automated USB Threat Defense**:
  - Instant removable-drive triage scan targeting high-risk autorun/worm vectors (`autorun.inf`, weaponized `.lnk` shortcuts, hidden payloads, `desktop.ini`, dual-extension decoys, executables/scripts) followed by optional background full-volume scan.
  - USB execution/policy profiles: `Prompt & Scan` (default), `Auto-Scan Only`, `Read-Only / Quarantine Unscanned`, and `Authorized USB Allowlist` (`VID:PID:Serial`).
  - **BadUSB / Spoofed HID Guard**: Detect newly enumerated composite/keyboard HID interfaces alongside mass-storage attachment and enforce user confirmation / policy alerting.
  - UI, CLI (`sentinel scan --removable`), and REST (`/api/v1/usb/devices`, `/api/v1/usb/policy`) integration.

### M8 — Triple Threat Intelligence & ClamAV / KicomAV Coverage Parity
- **3x Definition Expansion (`v1.3.1` → `v1.5.0` Target)**:
  - Triple verified SHA-256 definitions from **`19,069` → `>= 57,207+`** and curated provenance-validated YARA rules from **`161` → `>= 483+`** using verified public threat intelligence feeds (`ThreatFox`, `MalwareBazaar`, `URLhaus`, Nextron `signature-base`, SophosLabs `IoCs`, `Unit42`, `StrangerealIntel`, `AmnestyTech`) without introducing synthetic junk or false positives.
- **ClamAV Ecosystem Parity**:
  - Verified importer & native signature adapter supporting ClamAV signed `.cvd`/`.cld` containers and core database formats: exact hashes (`.hdb`/`.hsb` MD5/SHA-1/SHA-256), logical/pattern signatures (`.ndb`/`.ldb`), PE section hashes (`.mdb`/`.msb`), false-positive allowlists (`.fp`/`.sfp`), and Authenticode cert trust/revocation lists (`.crb`).
- **KicomAV Parity & Benign Corpus Gating**:
  - Complete format/unpacker parity (`NSIS`, `Inno Setup`, self-extracting installers, `CHM`, `MSI`, `RPM`, `DEB`, `ARJ`, `LHA/LZH`, `ACE`, `ALZ`, `EGG`) integrated into `sentinel/engine/scanning/archive/`.
  - Mandatory benign corpus false-positive regression (`0` false positives) + labeled malware recall benchmarking per batch.

### M9 — Zero-Bottleneck Sentinel Core Engine & High-Throughput File Pipeline
- **Eliminate Definition Load & Memory Bottlenecks (Fixes CI `MemoryError`)**:
  - Replace repeated full-file `json.loads(data/signatures.json)` in runtime startup and test fixtures with **streaming JSON / compact binary `.sdef` snapshot + SQLite WAL + memory-mapped (`mmap`) or Bloom pre-filter** lookup.
  - Share immutable reference-counted `DefinitionStore` and compiled `yara.Rules` instances across `SentinelEngine`, `RealTimeProtection`, and worker threads to hold RSS `< 64 MB` even at `60k–500k+` definitions.
- **Single-Pass Zero-Copy Inspection Pipeline**:
  - Replace per-detector re-opening/re-reading with a shared `FileSnapshot` / bounded `mmap` byte view: compute SHA-256, magic identity, entropy, PE/ELF headers, ImpHash/fuzzy digest, and YARA scan from **one I/O pass**.
  - **Fast-Path Early Filtering**: Content/magic-byte dispatch skipping inapplicable analyzers (`PEStaticAnalyzer` skipped on non-MZ files, `DocumentStaticAnalyzer` skipped on plain binaries) and Bloom/prefix pre-checks before SQLite lookups.
- **Non-Bottlenecking I/O & CPU Scheduling**:
  - Decouple I/O reader threads (ordered by directory/volume locality) from CPU analysis workers; skip/yield during high interactive system load; apply low I/O & CPU priority (`PROCESS_MODE_BACKGROUND_BEGIN` / `BELOW_NORMAL_PRIORITY_CLASS` on Windows, `ionice`/nice on Linux) for scheduled & background scans so desktop responsiveness never degrades.
  - **Engine Buffer & Memory API**: Add `scan_buffer()` (for AMSI/IPC scripts and in-memory streams) and bounded `scan_process_memory()` inspection for hollowed/reflective-injected modules.

### M10 — Enhanced K1–K5 Windows Kernel Integrations (Windows Defender Parity)
- **K1 — ELAM & Boot-Start Driver Architecture**:
  - Implement Early Launch Anti-Malware (`ELAM`) boot-start callback (`IoRegisterBootDriverCallback`) verifying early-boot driver certificates/hashes before third-party kernel modules initialize (`SERVICE_BOOT_START`).
  - Upgrade minifilter stream-context clean cache (`FltSetStreamContext`) invalidated by NTFS USN journal / `LastWriteTime` / `FileId` + signature epoch to avoid re-scanning unchanged files on hot OS paths.
- **K2 — Kernel Object & Registry Tamper Callbacks**:
  - Add `ObRegisterCallbacks` (`OB_OPERATION_HANDLE_CREATE` / `DUPLICATE`) stripping `PROCESS_TERMINATE`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, and `PROCESS_SUSPEND_RESUME` handle rights against `sentinel-service.exe`, `Sentinel.exe`, and scan workers.
  - Add `CmRegisterCallbackEx` protecting Sentinel SCM keys, ELAM config, exclusion lists, and Security Center state from unauthorized `RegSetValue`/`RegDeleteKey` writes.
- **K3 — AMSI Provider & Kernel Process/Thread/Image Notify Routines**:
  - Implement C++ COM **AMSI Provider DLL** (`IAntimalwareProvider`) forwarding PowerShell, WSH, VBScript, JScript, VBA macro, and `.NET` assembly buffers via bounded IPC to `SentinelEngine.scan_buffer()`.
  - Add `PsSetCreateProcessNotifyRoutineEx2`, `PsSetCreateThreadNotifyRoutine`, and `PsSetLoadImageNotifyRoutine` in the kernel driver for real-time process-creation blocking, remote-thread injection telemetry (`CreateRemoteThread` / cross-process APC), and unsigned DLL load inspection.
- **K4 — WFP Network Callout, Security Center Integration & Oplock-Safe Scanning**:
  - Add Windows Filtering Platform (`FwpsCalloutRegister` ALE connect/flow callout) to block verified C2 IPs/domains and correlate originating PID + creation time.
  - Register Sentinel with Windows Security Center (`WSC` / `SecurityCenter2` WMI API) and enforce oplock-aware `IRP_MJ_CREATE` / `IRP_MJ_CLEANUP` scanning (`<= 250 ms` fallback deadline).
- **K5 — Production WDK, Driver Verifier, HLK & WHQL Certification Gates**:
  - Secure official Microsoft Filter Manager altitude (`320000–329999`), pass `/W4 /WX` + Static Driver Verifier (SDV) + CodeQL clean, execute HLK & Driver Verifier 72h stress suites in isolated VMs, and obtain EV + Microsoft WHQL attestation.

### M11 — AV Self-Protection & Anti-Tampering Hardening
- **Service & Process Anti-Kill Defense**:
  - Enforce Windows **Protected Process Light (`PPL` / `Antimalware`)** for `sentinel-service.exe` (paired with ELAM/WHQL signing) alongside restricted SCM service DACLs denying `SERVICE_STOP`, `SERVICE_PAUSE_CONTINUE`, `DELETE`, and `WRITE_DAC` to non-SYSTEM / untrusted callers.
  - Configure automatic SCM recovery actions (`SC_ACTION_RESTART` at `1000 ms`) and dual-process watchdog health checks so unexpected termination immediately restarts protection and logs a critical tamper alert.
- **Protected Directories, Vault & Config Integrity**:
  - Lock `Program Files\Sentinel Security Suite`, `core_definitions.db`, `quarantine/`, `definitions_lkg/`, and policy JSONs via strict Windows SDDL ACLs (`LocalSystem` + `Administrators` read/execute/write only; standard users read-only/denied) plus symlink/reparse-point fail-closed checks (`FILE_FLAG_OPEN_REPARSE_POINT`).
  - Under K2/K4, block user-mode rename/delete/write attempts targeting Sentinel binaries, databases, or quarantine vaults directly in the minifilter pre-operation callbacks.
- **Tamper-Proof Settings, Updates & Audit Trail**:
  - Extend `TamperGuard` (`sentinel/engine/response/tamper.py`) with continuous runtime self-verification of executable/config SHA-256 digests, HMAC-chained tamper-evident logs, mandatory re-authentication / UAC confirmation before disabling Real-Time Protection or modifying exclusions (**Tamper Protection Toggle**), and automatic `definitions_lkg` self-healing on database corruption.

---

## 3. Delivery & Validation Policy

- All roadmap items use strict verification states: **Not started**, **In progress**, **Implemented not validated**, **Validated**, **Blocked**, or **Deferred**.
- No capability—especially K1–K5 kernel enforcement, PPL, or ClamAV/KicomAV format support—may be advertised as production-ready until its dedicated regression, adversarial, memory-boundedness, and Windows VM/WDK gates pass in CI.

---

**Document Version**: 5.2  
**Last Updated**: 2026-12-08  
**Owner**: Sentinel Open-Source Contributors  
**Status**: Active Development — `v1.3.3` App / `v1.3.4` Definitions DB Validated (59,892 SHA-256 + 515 YARA + 433 Contextual Indicators, Async Batch `mmap` Pipeline, USB + BadUSB Daemon, ClamAV/KicomAV Parity, Self-Protection & Defender K1–K5 Software Bridges); Hardware WDK/HLK/WHQL Signing Pending
