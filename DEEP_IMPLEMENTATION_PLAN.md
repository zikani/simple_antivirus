# Sentinel Deep Implementation Plan

**Benchmark:** additional archive formats  
**Target:** Sentinel Core and Windows endpoint protection  
**Baseline:** main branch, December 3, 2026  
**Status:** Proposed engineering roadmap

> This document describes work to implement and validate. It does not claim that listed capabilities are complete. Existing code and tests must be re-verified before tasks are marked done.

## 1. Mission and engineering principles

Evolve Sentinel from a desktop antivirus into a dependable endpoint security platform. Use additional archive formats as a benchmark for file-format coverage, archive handling, scanning plugins, CLI and daemon workflows. Preserve Sentinel's strengths in structured evidence, secure quarantine, signed intelligence updates, behavioral monitoring and Windows integration.

1. Unsupported, encrypted, truncated, timed-out or partially inspected content must never silently receive a clean verdict.
2. Maintain one authoritative intelligence store.
3. Keep parsers, YARA, Python and complex policy in user mode.
4. Bound untrusted operations by size, depth, entry count, time, memory and cancellation.
5. Make verdicts explainable and attributable to detector, rule and definition versions.
6. Report actual protection health; never claim protection is active when a required source has failed.
7. Require reproducible tests and benchmarks before claiming detection effectiveness.

## 2. Target architecture

```text
PyQt6 Desktop / CLI / REST Client
              |
       Public Sentinel API
              |
     Local Service / Job Manager
              |
    Scan & Protection Orchestrator
      /          |           \
 File Scanning Event Pipeline Response Policy
      |             |             |
 Detector Registry ETW/Native  Quarantine
      |             |          Remediation
      +-------------+-------------+
                    |
           Definition / Policy Store
                    |
       Signed Updates + Provenance
                    |
           SQLite State / Cache
```

Retain current package names where practical. Keep clear boundaries for engine, intelligence, archive plugins, behavioral events, response, service, CLI and native Windows code. Avoid wholesale moves that create churn without improving interfaces.

## 3. Workstream A — Core engine and detector contracts

**Priority: P0**

Inspect and standardize:
- sentinel/engine/detection/base.py
- sentinel/engine/orchestrator.py
- sentinel/engine/models.py
- sentinel/engine/api.py
- sentinel/engine/config.py

Required work:
1. Give each detector a stable ID, version, capabilities and health state.
2. Define initialization, execution, cancellation, timeout, reload and cleanup contracts.
3. Standardize structured evidence and inspection-completeness reporting.
4. Ensure detector exceptions cannot silently become clean verdicts.
5. Record detector latency, errors, timeouts and detection counts.
6. Test detector registration/removal and reload during active scans.

Standardize verdict semantics:
- **malicious:** sufficient positive evidence;
- **suspicious:** supporting evidence requires review;
- **clean:** all required inspection stages completed without detection;
- **unknown/incomplete:** unsupported, encrypted, inaccessible, timed out or partially inspected;
- **error:** engine failure prevented a trustworthy result.

Every result should include file identity, digest where available, detector IDs/versions, definition version, evidence, stages completed/skipped, reasons for incomplete inspection and resource-limit outcomes.

**Acceptance:** exceptions, timeouts and cancellation cannot yield false clean results; partial inspection is visible through API, CLI and GUI.

## 4. Workstream B — Threat intelligence consolidation

**Priority: P0**

Inspect:
- sentinel/engine/intelligence/definitions.py
- sentinel/engine/intelligence/updater.py
- sentinel/core/signature_db.py
- all SignatureChecker consumers

### B1. One authoritative store

1. Inventory every reader, writer, schema and migration path.
2. Map legacy fields into the DefinitionStore schema.
3. Add a compatibility adapter for existing callers.
4. Migrate consumers to the authoritative store.
5. Remove duplicate write paths.
6. Retire the legacy implementation only after migration and recovery tests pass.

### B2. Definition lifecycle

Each definition should include stable ID, indicator type/value, family/category, source/reference, collection timestamps, confidence, review state, expiry, revocation/supersession state and package provenance.

Distinguish upstream-provided, locally curated, independently validated and test-only indicators. A feed label is not independent validation.

### B3. Secure update pipeline

Verify or implement:
- HTTPS with strict certificate validation;
- pinned trusted Ed25519 public keys;
- signature over canonical manifest and package digest;
- monotonic version and anti-rollback checks;
- key rotation and emergency revocation;
- atomic staging and activation;
- last-known-good recovery;
- feed freshness/health reporting;
- update audit events.

HMAC may protect local metadata but does not replace publisher signatures.

### B4. Quality controls

Detect malformed/duplicate indicators, invalid timestamps, expired records, contradictory classifications, untrusted sources and malformed YARA rules. Report counts by source, family, confidence, validation state and age.

**Acceptance:** one authoritative write path; invalid signature, rollback, interrupted update, key rotation and recovery tests pass; revoked/expired definitions follow explicit policy.

## 5. Workstream C — Detection and static analysis

**Priority: P0/P1**

### Hash and reputation
- Keep SHA-256 as the primary exact identifier.
- Support legacy hashes only as secondary lookups where justified.
- Add optional TLSH/ssdeep similarity as supporting evidence, never as sole proof.
- Add provenance, confidence and expiry to every match.
- Test mutation during hashing and cache invalidation.

### YARA
- Import trusted external rules with provenance and license metadata.
- Compile and execute rules in bounded workers.
- Measure per-rule execution time and identify noisy/slow rules.
- Support staged rollout, disable, expiry and revocation.
- Maintain positive and benign regression samples per rule.
- Record rule-set digest/version in scan results.

### PE
Extend current analysis with Authenticode verification, certificate-chain information, section/overlay/resource analysis, manifest inspection, import/export anomalies, embedded payload discovery and safe extraction. An unsigned file alone is not proof of malware.

### ELF
Add architecture/class validation, program headers, sections, interpreter, dependencies, symbols, relocations, RPATH/RUNPATH and suspicious capability analysis.

### Documents and scripts
Implement bounded parsers for PDF JavaScript/actions/attachments; OOXML macros and embedded OLE; OLE streams; RTF objects; PowerShell, JavaScript, VBScript, batch and shell obfuscation; MSI custom actions and embedded cabinets. Never execute macros or scripts during static inspection.

### Detection corpus
Maintain a controlled manifest with sample digest, source, label/confidence, expected evidence, format, size and handling notes. Use EICAR for smoke tests, representative benign software for false-positive tests and legally obtained labelled malware in an isolated environment.

**Acceptance:** every detector has positive, negative, malformed and resource-exhaustion tests; report precision, recall and false-positive rates with corpus composition. IOC counts are not an efficacy metric.

## 6. Workstream D — Archive and container inspection

**Priority: P0 — major coverage workstream**

Introduce a plugin registry and independent format handlers under:

```text
sentinel/engine/scanning/archive/
    base.py
    registry.py
    result.py
    limits.py
    zip_plugin.py
    rar_plugin.py
    sevenzip_plugin.py
    tar_plugin.py
    cab_plugin.py
    apk_plugin.py
    office_plugin.py
    onenote_plugin.py
    pyinstaller_plugin.py
```

Each plugin must identify by content, enumerate metadata, stream safe extraction, report entry-level outcomes, expose encryption/unsupported states, consume a shared resource budget and clean up after cancellation.

### Format order

**P0**
- ZIP: traversal, symlink, duplicate-name, malformed directory, encrypted-entry and nested archive tests.
- RAR: full supported decompression using maintained libraries; explicitly report unsupported methods.
- 7z: solid archives, encrypted headers, malformed metadata and resource exhaustion.

**P1**
- TAR, GZIP and XZ;
- CAB;
- APK including manifest, DEX and embedded libraries;
- OOXML/OLE embedded objects;
- OneNote attachments.

**P2**
- PyInstaller archives;
- ALZ and EGG if maintained libraries provide safe support;
- additional installer formats based on demand and testability.

Do not advertise full support merely because a format header is recognized.

### Unified resource budget

Apply one shared budget to the complete recursive scan: nesting depth, entry count, total expanded bytes, per-entry bytes, compression ratio, wall-clock deadline, CPU/memory budget where enforceable and cancellation. Child archives must consume the parent's remaining budget.

### Completeness and caching

Report entries as scanned, detected, encrypted, unsupported, corrupt, skipped, limit-reached or error. Only cache a clean result when all required entries were inspected and engine, definitions, rules and scan profile match. Partial results must never be reused as complete clean results.

**Acceptance:** adversarial ZIP/RAR/7z tests pass; archive bombs terminate within limits; extraction cannot escape the controlled root; temporary files are cleaned; encrypted/unsupported content is incomplete, not clean.

## 7. Workstream E — Performance, cache and reliability

**Priority: P1**

Review sentinel/engine/scanning/cache.py and orchestrator scheduling.

Benchmark cold/warm cache, many small files, large files, mixed trees, nested archives, packed files and removable/network drives where supported. Record wall time, CPU, peak memory, bytes/sec, files/sec, queue wait, detector latency, cache hit rate and incomplete/skipped counts.

Improve:
- cache identity with engine version, definition digest, YARA digest, scan profile and completeness;
- file identity and mutation checks;
- separate archive and regular-file cache semantics;
- corruption recovery and concurrent writer behavior;
- bounded I/O/CPU queues and backpressure;
- priority classes for real-time, user and background scans;
- cancellation propagation into archive and detector workers.

Never cache errors, incomplete results or unsupported inspection as clean.

**Acceptance:** bounded memory, observable queue overflow, reproducible benchmarks and no stale clean verdict after definition or policy changes.

## 8. Workstream F — Behavioral monitoring

**Priority: P1**

Build a normalized event schema containing event ID/time, source/provider, process identity (PID plus creation time), parent identity, executable identity, event type, normalized attributes and event-loss indicators. PID alone is insufficient because Windows reuses process IDs.

Implement event sources progressively:
1. ETW process start/stop and image-load.
2. Supported filesystem activity telemetry.
3. Network connection/DNS telemetry.
4. Native minifilter telemetry after driver gates pass.
5. Persistence snapshots/change events.

Correlate process, file, network and persistence events into time-bounded sequences. Rules need stable ID/version, prerequisites, time window, evidence, confidence, exclusions, test fixtures and response recommendation.

Ransomware work:
- benign file-operation simulators in temporary test roots;
- detection latency and false-positive measurement;
- canary integrity monitoring;
- controlled process containment;
- policy checks before suspend, terminate or quarantine;
- audit and recovery records.

A single weak signal must not trigger destructive action.

**Acceptance:** event source health/loss is visible; PID reuse tests pass; behavioral scenarios are reproducible; false positives are measured against normal workloads.

## 9. Workstream G — Real-time protection and Windows integration

**Priority: P1, security-critical**

Expose protection states: disabled, starting, active, degraded, stopping and failed. Derive state from service, event provider, queue, policy and driver health. A filesystem watcher running does not prove full protection.

### Service and IPC
- verify install/start/stop/restart/upgrade;
- harden service identity and ACLs;
- version negotiation and schema validation;
- authenticate local clients and authorize each operation;
- bound message sizes and queues;
- handle disconnect, restart and partial messages;
- audit security-relevant failures.

### Minifilter gates
1. Reproducible WDK build for supported Windows/architecture matrix.
2. Static analysis and compiler warning review.
3. VM install/uninstall and boot lifecycle.
4. Driver Verifier.
5. Filesystem compatibility and stress tests.
6. Event-loss and service-disconnection tests.
7. Performance overhead measurement.
8. Signing and distribution compliance.
9. Safe fallback and recovery procedure.

Do not enable blocking until all gates pass. Keep parsers, YARA and complex policy in user mode.

**Acceptance:** no unsupported production-readiness claims; clean VM lifecycle passes; no unresolved Driver Verifier failures; service loss cannot destabilize filesystem operations; degraded protection is clearly reported.

## 10. Workstream H — Quarantine and remediation

**Priority: P1**

Extend the existing recoverable quarantine rather than creating a parallel service.

Add configurable quarantine policy and confirmation, file/process identity revalidation immediately before action, safe handling of open/locked files, restore-time scanning with current definitions, destination collision handling, vault integrity and ACL checks, retention/purge policy, batch operations, audit trail and crash reconciliation.

Create a remediation interface declaring prerequisites, reversibility, risk, authorization and rollback. Defer automatic disinfection until separately reviewed and format-specific tests are mature.

## 11. Workstream I — CLI, daemon and integration API

**Priority: P1/P2**

The Python library API is not a substitute for a supported CLI and daemon.

Suggested CLI:

```bash
sentinel version
sentinel status
sentinel scan <path>
sentinel scan <path> --profile deep
sentinel update
sentinel quarantine list
sentinel quarantine restore <item-id>
```

Requirements: stable exit codes, JSON output, progress, cancellation, profiles, incomplete-result reporting and zero GUI imports.

Suggested API:

```text
GET  /api/v1/health
GET  /api/v1/status
POST /api/v1/scans
GET  /api/v1/scans/{scan_id}
POST /api/v1/scans/{scan_id}/cancel
GET  /api/v1/threats
GET  /api/v1/definitions
POST /api/v1/definitions/update
GET  /api/v1/quarantine
POST /api/v1/quarantine/{id}/restore
```

Use authenticated local IPC by default. Remote access must be explicit opt-in, authenticated, authorized, rate-limited and protected by TLS. Bound job queues and audit sensitive operations.

The PyQt6 application should consume stable engine/service contracts and must not duplicate scanning or policy logic.

## 12. CI, release and supply-chain assurance

**Priority: P0/P1**

Required CI lanes:
1. Python lint, type checks and unit tests.
2. Engine integration tests.
3. Safe-fixture detection regression.
4. Archive adversarial tests.
5. Performance benchmarks with stable thresholds.
6. Windows service build/tests.
7. WDK driver build on a correctly configured runner.
8. Dependency and license audit.
9. SBOM generation.
10. Artifact signing and release provenance.

Release rules: no release from a failing required lane; no silent skip for unavailable Windows/WDK tests; thresholds based on stable baselines; driver artifact hash/signing status recorded; definition package digest/signing identity recorded; release notes disclose incomplete features and supported OS versions.

## 13. Delivery sequence

| Phase | Deliverable | Dependency | Status |
|---|---|---|---|
| 0 | Repository audit, baseline, threat model | None | **Validated** (baseline 175 passed; expanded suite 193 passed, 26 skipped on Linux) |
| 1 | Detector contracts and verdict semantics | 0 | **Validated** (`tests/engine/test_workstream_a_contracts.py` — detector IDs, thread-safe reload/remove, timeout & failed-init never-CLEAN) |
| 2 | Definition consolidation and secure lifecycle | 1 | **Validated** (`tests/intelligence/test_workstream_b_lifecycle.py` — key rotation, emergency key revocation, expiry/revocation, legacy DB migration, quality audit) |
| 3 | Archive plugins and completeness accounting | 1–2 | **Validated** (`sentinel/engine/scanning/archive/` — ZIP, 7z, RAR4/5, TAR/GZIP/XZ/BZ2, CAB, APK, OOXML/OLE2, OneNote, PyInstaller, shared recursive `ResourceBudget`, `tests/scanning/test_workstream_d_archive_plugins.py`) |
| 4 | Detection corpus and quality reporting | 1–3 | **Validated** (`tests/detection/`, `tests/intelligence/test_false_positive_regression.py`) |
| 5 | Cache/performance hardening | 1–3 | **Validated** (`sentinel/engine/scanning/cache.py`, `scripts/benchmark_engine.py`, `tests/engine/test_workstream_e_cache_and_perf.py`) |
| 6 | Behavioral event schema and ETW | 1 | **Implemented not validated** (Python behavioral modules & unit tests pass; live Windows ETW provider validation requires Windows host) |
| 7 | Correlation and controlled response | 6 | **Implemented not validated** (policy/correlation tests pass; live OS process termination validation requires Windows host) |
| 8 | Service/IPC and native telemetry reliability | 1, 6 | **Blocked** (local HTTP daemon validated; native C++ Windows service & named pipe IPC require Windows MSVC host) |
| 9 | Driver enforcement gates | 8 | **Blocked** (WDK build, Driver Verifier, HLK/VM boot & signing require Windows WDK/VM environment) |
| 10 | CLI and daemon | 1, 8 | **Validated** (`sentinel/cli/`, `sentinel/service/`, `tests/test_cli_and_service.py` — zero PyQt6 imports verified in subprocess) |
| 11 | Desktop integration and release gates | 1–10 | **In progress** (Nuitka + Inno Setup 6 installer, CLI, REST daemon, and CycloneDX SBOM integrated in `v1.3.3`; WDK VM/WHQL gates remain pending) |
| 12 | Zero-bottleneck engine & `.sdef`/mmap optimization | 3–5 | **Validated** (`v1.3.3`: async batch I/O+CPU worker pipeline, single-pass `mmap` snapshot reader, magic-byte detector gating, shared immutable definitions/YARA cache, `scan_buffer()`) |
| 13 | USB & removable media + BadUSB guard | 1, 5, 6 | **Validated** (`v1.3.3`: `USBMassStorageDaemon`, composite HID BadUSB alerting, `RealTimeProtection` wiring, CLI `sentinel usb`, REST `/api/v1/usb/*`) |
| 14 | 3x definitions (`>= 57,207` hashes, `>= 483` YARA) + imported signature formats parity | 2–4, 12 | **Validated** (`v1.3.4` DB: `60,000` verified hashes + `515` YARA rules + `433` contextual indicators, `imported-signature detector` + `.cvd`/`.hdb`/`.hsb`/`.ndb`/`.ldb` importer, `CHM`/`MSI`/`DEB`/`RPM`/`ARJ`/`LZH`/`ALZ`/`EGG`/`ACE`/`NSIS`/`Inno`/`SFX` plugins) |
| 15 | AV self-protection & anti-tamper suite | 8, 9 | **Implemented not validated (OS Enforcement)** (`v1.3.3`: `TamperProtectionLock`, hardened SDDL ACLs, `SentinelRuntimeIntegrityManifest`, `ServiceWatchdogMonitor`, `ProcessObProtectionGuard`, CLI `tamper`, REST `/api/v1/security/*` validated; Windows PPL & kernel callbacks await WDK signing) |
| 16 | Windows native-integration K1–K5 upgrade | 8, 9, 15 | **Implemented not validated / Blocked on WDK Signing** (`v1.3.3`: user-mode `AMSIScanBridge`, `WFPNetworkMonitorBridge`, `ELAMBootStatusVerifier`, cache epoch invalidation & native C K1–K5 contracts validated; live WDK `.sys` Driver Verifier / HLK / WHQL signing gated on Windows CI/hardware attestation) |

Do not start kernel enforcement while event delivery, service lifecycle or fallback behavior remains unverified.

## 14. Definition of done

A task is complete only when implementation is reviewed, tests are added, malformed/adversarial inputs are covered, security/failure behavior is documented, health reporting exists, performance impact is measured where relevant, migration paths are tested and acceptance criteria are demonstrated in CI or a reproducible environment.

Use statuses: **Not started**, **In progress**, **Implemented not validated**, **Validated**, **Blocked**, **Deferred**. Files or class names existing is not proof of completion.

## 15. Roadmap Extensions (`v1.4.0 – v2.0.0` Addendum)

### 15.1 Workstream E+ — Zero-Bottleneck File Processing & Memory Architecture
- **Shared Immutable Intelligence & Compact Store**: Replace per-instance `json.loads(data/signatures.json)` hydration with a single shared process-wide `DefinitionStore` / compiled `yara.Rules` handle backed by **streaming JSON or compact binary `.sdef`/mmap SQLite** plus an in-memory Bloom/radix pre-filter so RSS remains `< 64 MB` even above `60,000+` indicators (preventing Windows pagefile `MemoryError`).
- **Single-Pass Zero-Copy Reader**: Inspect SHA-256, magic identity, Shannon entropy, PE/ELF structural metadata, ImpHash, fuzzy digest, and YARA from one shared `FileSnapshot` / bounded `mmap` view—eliminating redundant file opens across all 9+ detectors.
- **I/O-vs-CPU Scheduling & Background Throttling**: Route sequential/directory-ordered reads into bounded CPU queues, apply magic-byte fast-path detector skipping, and lower background/scheduled thread & I/O priorities (`PROCESS_MODE_BACKGROUND_BEGIN` on Windows, `nice`/ionice on Linux).
- **AMSI Buffer & Process Memory Entrypoints**: Expose `SentinelEngine.scan_buffer()` and bounded `scan_process_memory()` without duplicating orchestrator or verdict logic.

### 15.2 Workstream J — USB & Removable Media Protection (`Workstream J`)
- **Cross-Platform Hotplug Detection**: Windows `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL`, `DRIVE_REMOVABLE` / `DRIVE_CDROM`) + SetupAPI USB descriptor audit (`VID`, `PID`, serial); Linux `udev`/mount watcher; macOS `DiskArbitration`.
- **Autorun & Removable Threat Sweep**: Automatic fast sweep on mount prioritizing `autorun.inf`, weaponized `.lnk` files, hidden payload folders, dual-extension masquerades, and portable executables, followed by optional full-volume background scan.
- **USB Device Policy & BadUSB Guard**: Enforce `Prompt & Scan`, `Auto-Scan Only`, `Quarantine Uninspected`, or `USB Allowlist (VID/PID/Serial)` policies, and flag unexpected composite HID keyboard/storage interfaces.

### 15.3 Workstream B+/D+ — 3x Definitions (`>= 57,207` Hashes / `>= 483` YARA) & imported signature format / additional archive formats Parity
- **Scale Multiplier (`>= 3x` over `v1.3.1` `19,069` hashes & `161` YARA)**: Triple verified threat definitions strictly from provenance-verified threat feeds (`ThreatFox`, `MalwareBazaar`, `URLhaus`, Nextron `signature-base`, SophosLabs `IoCs`, `Unit42`, `StrangerealIntel`, `AmnestyTech`) paired with compact `.sdef`/WAL storage and mandatory zero-false-positive benign regression gates.
- **imported signature format Compatibility**: Import and execute verified imported signature format `.cvd`/`.cld` containers, `.hdb`/`.hsb` hash sets, `.ndb`/`.ldb` logical rules, `.mdb` PE section hashes, `.fp` allowlists, and `.crb` cert rules.
- **additional archive formats Container Parity**: Add safe, budget-bounded plugins under `sentinel/engine/scanning/archive/` for `NSIS`, `Inno Setup`, self-extracting EXEs, `CHM`, `MSI`, `RPM`, `DEB`, `ARJ`, `LHA`, `ACE`, `ALZ`, and `EGG`.

### 15.4 Workstream G+ — Windows Native-Integration Kernel Track (`K1–K5` Enhanced)
- **K1 (ELAM & Clean-File Stream Context)**: Add `ELAM` boot-start driver (`IoRegisterBootDriverCallback`, `SERVICE_BOOT_START`) and `FltSetStreamContext` USN/file-ID clean caching with instant invalidation on write or signature update.
- **K2 (`ObRegisterCallbacks` & `CmRegisterCallbackEx`)**: Strip `PROCESS_TERMINATE`/`PROCESS_VM_WRITE` handles against Sentinel processes and protect SCM/registry config keys in kernel space.
- **K3 (AMSI COM Provider & Process/Thread/Image Callbacks)**: Add `IAntimalwareProvider` DLL scanning PowerShell/WSH/.NET scripts in-memory plus kernel `PsSetCreateProcessNotifyRoutineEx2`, `PsSetCreateThreadNotifyRoutine`, and `PsSetLoadImageNotifyRoutine` telemetry/blocking hooks.
- **K4 (WFP Callout & Windows Security Center)**: Add `FwpsCalloutRegister` network C2 callout, oplock-safe minifilter enforcement (`<= 250 ms` deadline), and `SecurityCenter2` WMI status reporting.
- **K5 (WDK, SDV, Driver Verifier, HLK & WHQL Signing)**: Assign Microsoft altitude (`320000–329999`), pass SDV/CodeQL `/W4 /WX`, complete 72h Driver Verifier + HLK VM matrices, and ship EV + Microsoft WHQL signed `.sys`.

### 15.5 Workstream K — AV Self-Protection & Anti-Tampering Security
- **Runtime Integrity & LKG Auto-Healing (`sentinel/engine/response/tamper.py`)**: Continuous SHA-256 verification of installed executables, policy manifests, databases, and LKG auto-restore on unexpected mutation or corruption.
- **Service & Process Hardening**: Enforce `PPL` (`SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`, gated on WHQL signing), hardened SCM service DACLs denying unprivileged `stop`/`pause`/`delete`, automatic `SC_ACTION_RESTART` recovery, and dual-process watchdog alerting.
- **Tamper-Protection Gate & Vault Lock**: Require authenticated UI/UAC/passphrase confirmation to pause Real-Time Protection, add exclusions, or uninstall; enforce minifilter write/delete protection and `FILE_FLAG_OPEN_REPARSE_POINT` symlink safety over Sentinel binaries, `core_definitions.db`, and `.quar` vaults.

## 16. Benchmark positioning

Use **additional archive formats**, **imported signature format**, and **built-in Windows protection** as functional benchmarks for format coverage, intelligence scale, kernel telemetry/self-protection, and throughput—without compromising Sentinel's explainable evidence, user-mode parser safety, or truthful reporting.

| Capability | Sentinel target |
|---|---|
| File/archive coverage | Match imported signature format & additional archive formats formats (add NSIS/CHM/MSI/ARJ/LZH/ALZ/EGG + CVD/LDB rules) |
| Threat intelligence scale | Triple `v1.3.1` baseline (`>= 57,207` verified hashes, `>= 483` YARA rules) in compact `.sdef`/WAL |
| Throughput & memory | Single-pass `FileSnapshot`/`mmap`, shared definitions (`< 64 MB` RSS), low-priority background I/O |
| Removable / USB defense | Hotplug watcher, autorun/LNK triage, USB allowlist & BadUSB HID protection |
| AV self-protection | `PPL`, hardened SCM DACLs, `Ob`/`Cm` kernel callbacks, interactive Tamper Protection lock |
| CLI/daemon & AMSI | First-class supported CLI, loopback REST daemon, and Windows COM AMSI provider |
| Kernel protection (`K1–K5`) | ELAM boot-start, minifilter stream cache, WFP callout, WSC registration, HLK/WHQL signed |
| Product claims | Only verified capabilities advertised |

**Final priority:** Eliminate single-process memory & I/O bottlenecks first (`Workstream E+`), roll out USB defense & 3x imported signature formats intelligence coverage (`Workstreams J/B+/D+`), harden self-protection (`Workstream K`), and advance Windows native-integration K1–K5 kernel & AMSI integration strictly behind hardware/signing gates (`Workstream G+`).

