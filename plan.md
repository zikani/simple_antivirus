# Sentinel Security Suite — Sentinel Core, Endpoint Expansion & Windows Native Protection Roadmap

## Executive Summary

Sentinel Security Suite is an open-source (GPL-3.0) desktop and endpoint security suite featuring a **PyQt6 desktop application (`sentinel/ui/` & `sentinel/core/`)**, an **independent PyQt6-free Python scanning engine (`sentinel/engine/`)**, **headless CLI & loopback REST daemon (`sentinel/cli/`, `sentinel/service/`)**, and **native Windows service/minifilter foundations (`native/`)**. Sentinel is engineered **Windows-first** with **Linux (and macOS) secondary support**.

- **Current Release Baseline**: `v1.3.3` App / `v1.3.4` Definitions DB (`60,000` verified SHA-256 definitions, `515` curated YARA rules, `433` contextual indicators, `10` static/imported-signature/heuristic/similarity detectors, async batch `mmap` worker pipeline, `USBMassStorageDaemon`, AV self-protection, Nuitka + Inno Setup 6 installer, CycloneDX 1.5 SBOM)
- **Next Target Track**: Phase 3 — controlled prevention readiness and production hardening (`v1.4.0 – v2.0.0`), beginning with an opt-in, narrowly scoped Windows minifilter pilot after Phase 2 CI and Windows VM gates; registry/process/network capabilities remain separate validation tracks.
- **Kernel enforcement objective**: move from callback/telemetry foundations to narrowly scoped, policy-driven prevention on Windows. Enable each capability only after Windows VM validation, fail-safe behavior, rollback, performance, and false-positive gates pass.
- **Primary Target**: Windows 10 / Windows 11 (x64; ARM64 post-x64 validation)
- **Secondary Targets**: Desktop Linux (X11/Wayland + headless Xvfb/noVNC) and macOS
- **Truthful Scope Boundary**: `v1.3.3` + `v1.3.4` DB delivers production user-mode inspection, USB auto-scan + BadUSB guard, 3.14x threat definitions + additional signature-format coverage, async batch `mmap` file processing, PBKDF2/SDDL self-protection, and K1–K5 user-mode/native C contract bridges (`AMSIScanBridge`, `WFPNetworkMonitorBridge`, `ProcessObProtectionGuard`, `ELAMBootStatusVerifier`). Live Windows `.sys` WDK Driver Verifier, HLK VM certification, COM AMSI registration, PPL launch, and Microsoft WHQL signing attestation remain gated behind Windows WDK/HLK runners.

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
- ✅ **M8 — Expanded Threat Definitions (`v1.3.4` DB: `60,000` SHA-256 / `515` YARA / `433` Contextual) & Expanded Signature Format Support**
  - Expanded verified corpus (`3.14x` hashes over `19,069` seed / `3.20x` YARA over `161` seed) across URLhaus, MalwareBazaar, Unit42, Nextron signature-base, AmnestyTech, StrangerealIntel, and Botvrij.eu; implemented `imported-signature detector` + `.hdb`/`.hsb`/`.ndb`/`.ldb`/`.fp`/`.cvd` importer; and added `CHM`, `MSI`, `DEB`, `RPM`, `ARJ`, `LZH`, `ALZ`, `EGG`, `ACE`, `NSIS`, `Inno`, and PE SFX archive plugins.
- ✅ **M9 — Async Batch `mmap` Engine & Memory Optimization (`v1.3.3`)**
  - Eliminated CI `MemoryError` via shared immutable baseline/YARA caches and chunked SBOM hashing; added decoupled async I/O+CPU batch pipeline (`run_async_batch_pipeline`), single-pass `mmap` snapshots, magic-byte detector gating, and `scan_buffer()`.
- 🔧 **M10 & M11 — Native-Integration K1–K5 Bridges & AV Self-Protection (`v1.3.3` Software Validated; WDK/WHQL Pending)**
  - Added `TamperProtectionLock`, hardened SDDL ACLs, `SentinelRuntimeIntegrityManifest`, `ServiceWatchdogMonitor`, `AMSIScanBridge`, `WFPNetworkMonitorBridge`, `ProcessObProtectionGuard`, `ELAMBootStatusVerifier`, and native C K1–K5 protocol contracts; kernel `.sys` Driver Verifier / HLK / WHQL signing remain gated on Windows WDK/HLK runners.

---

## 2. Product Direction — Sentinel 2.0: Reliable Endpoint Protection

The next release cycle should prioritize **trustworthy protection, recoverability, and operational reliability** over feature-count or superficial “native integration”. Sentinel already has substantial scanning, intelligence, quarantine, USB, CLI/API, and Windows integration foundations. The main product risk is now integration complexity: multiple paths to the same state, unclear capability readiness, and native features that can be mistaken for production enforcement before their platform validation is complete.

### Product principles

1. **Correctness before breadth.** A scan must report what it actually inspected. Inaccessible, skipped, timed-out, encrypted, unsupported, or changed-during-scan content must never silently become “clean”.
2. **Conservative, explainable response.** Detection evidence must include provenance, detector identity/version, confidence, and a human-readable explanation. Weak contextual indicators alone must not trigger destructive remediation.
3. **One authoritative engine.** `sentinel/engine/` remains the PyQt6-free source of truth. Desktop UI, CLI, and local daemon are clients/adapters, not competing implementations of scanning, definitions, policy, or quarantine.
4. **Safe failure and recovery.** Updates, quarantine, service restart, database migration, and shutdown must be crash-safe, idempotent where possible, and recoverable after interruption or power loss.
5. **Honest capability claims.** Distinguish implemented, platform-supported, enabled, running, healthy, and independently validated. A UI toggle or software bridge is not proof that a kernel capability is active.
6. **Open core protection.** Keep essential local scanning, detection, real-time protection, quarantine, definition verification, CLI, and local administration open source. Monetize fleet management, enterprise workflows, support, deployment, and optional hosted intelligence—not basic safety controls.

### Target architecture and ownership

| Layer | Responsibility | Rule |
|---|---|---|
| `sentinel/engine/` | Scanning, detectors, verdicts, definitions, cache, quarantine services, policy, health, telemetry | PyQt-free and authoritative |
| `sentinel/core/` | Desktop compatibility adapters and Qt signal translation | No second source of truth |
| `sentinel/ui/` | Presentation, user workflows, explanations and notifications | Display real engine state; never invent protection status |
| `sentinel/cli/` | Scriptable local administration and automation | Reuse the same engine/service contracts |
| `sentinel/service/` | Authenticated loopback daemon, jobs and local API | Narrow attack surface; no public internet binding by default |
| `native/` | OS-specific service, minifilter and platform bridges | Isolated from Python detection logic; validate independently |
| Future management plane | Fleet, tenant, roles, central policy and reporting | Separate service and trust boundary; not required for local protection |

### 2.1 P0 — Trust, correctness and recovery (next release gate)

**Goal:** Make every security decision explainable, bounded, testable, and recoverable before adding more detection surfaces.

- [ ] **Verdict and response policy**
  - Audit `sentinel/engine/verdict.py` and all callers that can quarantine, block, or delete.
  - Require structured evidence provenance, detector identity/version, confidence, and stable reason codes.
  - Define explicit outcomes: clean, suspicious, malicious, test artifact, unsupported, incomplete, and error.
  - Keep weak/context-only evidence non-destructive. Require a documented threshold and policy authorization for automatic quarantine.
  - Add verdict explanations and regression tests for conflicting evidence, stale definitions, detector errors, and incomplete scans.
- [ ] **Inspection completeness and result contracts**
  - Review `sentinel/engine/models.py`, `orchestrator.py`, and scan adapters.
  - Preserve per-file outcomes and scan completeness: skipped, denied, timed out, cancelled, changed during scan, encrypted, unsupported, and failed.
  - Make summaries distinguish “no threats found” from “not fully inspected”.
  - Ensure cancellation and timeout are represented as incomplete, never as clean.
- [ ] **One authoritative intelligence store**
  - Make `DefinitionStore` the only write authority for definitions.
  - Inventory all consumers of legacy signature databases/files; migrate them and remove duplicate update paths.
  - Add schema migrations, transactional imports, provenance, source/license metadata, expiry, revocation, supersession, and definition-set identifiers.
  - Invalidate scan cache entries whenever definitions, YARA rules, detector versions, policy, or trust state changes.
- [ ] **Quarantine integrity and recovery**
  - Treat the engine quarantine service as authoritative; desktop databases are projections/views.
  - Verify content hash and metadata before restore; re-scan or re-evaluate before allowing restore where policy requires.
  - Add idempotent operation IDs, startup reconciliation, crash/power-loss tests, key-loss behavior, retention policy, and explicit restore eligibility.
  - Do not automatically delete quarantined content as a normal scan side effect.
- [ ] **Update and service reliability**
  - Exercise signed update verification, anti-rollback, staging, activation, last-known-good recovery, and interrupted-update recovery.
  - Keep signing private keys outside the application and endpoint.
  - Add service startup/shutdown lifecycle tests, watchdog recovery tests, and deterministic resource cleanup.
- [ ] **Local API hardening**
  - Review every `sentinel/service/` route for strict request schemas, path validation, authorization scopes, size limits, timeouts, rate limits, and job ownership.
  - Bind to loopback by default; require an explicit, documented secure deployment mode for any remote access.
  - Prevent arbitrary filesystem access and privilege escalation through scan, quarantine, update, and USB endpoints.
- [ ] **Release evidence**
  - Add adversarial tests for malformed archives, parser crashes, symlinks/reparse points, cache tampering, database corruption, update rollback, API abuse, and concurrent operations.
  - Maintain a labeled benign corpus and known-threat regression corpus. Track false positives and false negatives; do not claim “zero false positives” without publishing corpus scope and test method.
  - Publish reproducible test results, dependency/license inventory, SBOM, and known limitations with each release.

**P0 exit criteria:** all destructive actions are covered by verdict-policy tests; incomplete scans cannot report clean; one authoritative definition/quarantine path exists; update and quarantine recovery tests pass; local API security tests pass; no unresolved critical/high security defect ships.

### 2.2 P1 — Maintainable detection and endpoint protection

**Goal:** Improve useful protection without turning the engine into an unbounded collection of detectors.

- [ ] **Detector contract and isolation**
  - Extend `sentinel/engine/detection/base.py` with stable detector IDs, API version, trust level, declared capabilities, resource budgets, cancellation, structured diagnostics, and health.
  - Define a versioned detector/plugin contract. Third-party or experimental detectors must not receive unrestricted filesystem, network, or process privileges.
  - Apply per-detector time, memory, output-size, and concurrency budgets; isolate risky parsers where practical.
- [ ] **Bounded scan orchestration**
  - Preserve bounded queues and worker pools; add fairness, priority scheduling, backpressure, shared scan budgets, and per-stage telemetry.
  - Add limits for total scan duration, files, bytes, directory count, archive expansion, nested depth, and detector CPU/time.
  - Do not create a thread or process per file. Make cancellation and shutdown deterministic.
- [ ] **File identity and traversal safety**
  - Strengthen platform-specific identity checks, mutation detection, sparse-file handling, symlink/junction/reparse-point policies, network-share policy, and volume boundaries.
  - Treat file type detection as a confidence-bearing inspection hint; magic bytes alone do not prove a valid or safe format.
- [ ] **Detection quality**
  - Keep hash and signed intelligence matching fast and provenance-aware.
  - Add focused detectors only where there is a test corpus and a clear threat model: script abuse, masquerading, persistence, suspicious process behavior, ransomware-like file activity, and document threats.
  - Separate weak contextual signals from strong evidence. Add per-detector false-positive/latency reporting and rule expiry/revocation.
- [ ] **Cache correctness**
  - Bind cache entries to file identity/content hash, engine version, detector versions, definition epoch, YARA package digest, scan profile, and policy revision.
  - Never cache incomplete, failed, cancelled, or untrusted results as clean.
  - Test corruption, key loss, concurrent access, and invalidation after updates.
- [ ] **Real-time monitoring refactor**
  - Reduce `sentinel/core/realtime.py` to a compatibility/UI adapter over engine-owned monitoring services.
  - Separate event collection, debouncing, reconciliation, correlation, policy, and response.
  - Persist recovery checkpoints and reconcile after missed events or service restarts; expose monitor health and event-loss indicators.
- [ ] **Process and network visibility**
  - Add process, persistence, and network telemetry only with explicit platform support, privacy controls, bounded collection, and evidence provenance.
  - Correlate events using stable process identity (PID plus creation time) and revalidate file identity before response.
  - Keep telemetry-only/audit-only modes until enforcement is independently validated.

**P1 exit criteria:** detector contracts and budgets are tested; cache invalidation is reliable; real-time monitoring recovers from missed events; new detectors have documented threat models and regression corpora; process/network visibility is clearly labeled by platform and readiness.

### 2.3 P1 — Windows native validation track (separate release gate)

**Goal:** Complete native work safely without making kernel enforcement a dependency for the user-mode product.

- [ ] Establish reproducible Windows WDK build runners and supported compiler/SDK versions.
- [ ] Compile all native service, protocol, and minifilter projects with warnings treated as errors; run Static Driver Verifier and CodeQL where applicable.
- [ ] Validate named-pipe ACLs, message schemas, size limits, version negotiation, sequence/replay handling, and fail-closed parsing.
- [ ] Run isolated VM tests with Driver Verifier, crash/reboot/uninstall tests, load/unload stress, and performance impact measurements.
- [ ] Validate minifilter altitude allocation and Microsoft signing/attestation requirements before distribution.
- [ ] Keep minifilter behavior telemetry-first. Introduce narrowly scoped enforcement only after explicit threat-model review, deadline/fallback testing, rollback testing, and independent Windows validation.
- [ ] Treat ELAM, PPL, AMSI provider registration, WFP callouts, process callbacks, and Security Center integration as separate capabilities with separate validation evidence. A bridge or contract stub is not a completed OS integration.

**Windows gate:** no kernel enforcement or boot protection is advertised as production-ready until the relevant driver is built, signed, installed, stress-tested, and validated on supported Windows versions. Never put Python, YARA, archive parsing, or complex policy evaluation in kernel mode.

### 2.4 P1 — Aggressive Windows kernel enforcement programme

**Goal:** Deliver real-time prevention in the Windows kernel where Windows provides a supported, narrowly scoped callback or filter interface. “Aggressive” means broad, disciplined coverage and fast iteration—not complex detection logic in kernel mode, blocking unknown activity by default, or shipping unvalidated drivers.

**Implementation boundary**
- Keep parsing, YARA, hash intelligence, reputation, machine learning, correlation, and complex policy evaluation in the user-mode engine/service.
- Kernel callbacks perform bounded operations only: validate request metadata, capture minimal event context, enforce an already-authorized narrow decision, and emit a versioned event to the service.
- Define behavior for service unavailable, queue full, timeout, policy unavailable, malformed message, and driver restart. Each operation needs a documented fail-open/fail-closed decision based on its Windows callback contract; never wait indefinitely in a callback.
- Never trust executable basename, PID alone, user-supplied paths, or a claimed signer as identity. Bind decisions to process generation (PID + creation time), kernel-observed object identity, and independently verified signer/file identity where available.
- Roll out as **audit → alert → opt-in enforcement → staged default-on**. Maintain emergency disable, signed policy rollback, safe mode/uninstall, and a known-good driver recovery path.

**Workstream A — Kernel minifilter file-system prevention**
- [ ] Audit native minifilter source and inventory every registered operation, altitude requirement, IRQL/context restriction, and teardown path.
- [ ] Implement a bounded pre-operation policy gate for a deliberately limited set of operations (initially create/write/set-information/rename/delete as supported); do not intercept every I/O path indiscriminately.
- [ ] Add a user-mode decision protocol with strict versioning, request IDs, sequence numbers, bounded payloads, deadlines, and authenticated service identity. Cache only short-lived, policy-versioned decisions whose object and process identity remain valid.
- [ ] Add protected-file and ransomware-style controls only with measured behavior and a documented allowlist model; avoid broad path-only rules and avoid blocking OS-critical boot/update activity.
- [ ] Test paging I/O, cached I/O, re-entrancy, transactions, network/removable volumes, alternate data streams, reparse points, hard links, rename races, oplocks, and high-I/O workloads.
- [ ] Ensure cancellation, cleanup, unload, service disconnect, and driver restart cannot strand I/O or leak references/resources.
- [ ] Publish p50/p95/p99 added I/O latency, throughput impact, event loss, and deadlock/bugcheck results against a defined budget.

**Workstream B — Registry persistence and security-setting protection**
- [ ] Complete CmRegisterCallbackEx lifecycle and operation coverage; safely capture pre/post data and distinguish create/open/set/delete/rename/security operations.
- [ ] Replace basename-based trusted-process exceptions with verified process identity and signer policy. A filename resembling a system executable is never proof of trust.
- [ ] Implement narrow, versioned rules for high-risk persistence and security-control locations, with per-operation semantics and explicit exclusions for servicing, installers, and legitimate management tools.
- [ ] Start in audit mode; enforce only selected high-confidence operations with an explainable block reason and tested restore/rollback.
- [ ] Preserve original registry value/type and relevant security metadata before remediation. Make rollback idempotent and safe across reboot.
- [ ] Test benign Windows workloads, software installation/update, service creation, scheduled tasks, policy refresh, accessibility tools, and security software interoperability.

**Workstream C — Process and image-load controls**
- [ ] Harden process-create, process-exit, and image-load callback registration, ordering, teardown, and health reporting.
- [ ] Use callbacks for telemetry and narrowly justified controls only; perform signature/reputation analysis in user mode.
- [ ] Add a decision handshake only for operations whose callback contract permits a bounded wait; otherwise record telemetry and respond asynchronously.
- [ ] Revalidate process generation immediately before user-mode containment. PID + creation time being present is not proof that the process still exists or is the same instance.
- [ ] Do not implement broad process termination or image-load denial until boot-critical, accessibility, anti-cheat, security-tool, and application compatibility tests pass.

**Workstream D — Network enforcement (separate WFP driver/callout gate)**
- [ ] Treat WFP as a separately versioned native component and capability; telemetry bridges do not constitute network blocking.
- [ ] Specify supported layers, flow/context lifetime, classify rights, pend/complete behavior, injection handling, and resource cleanup before implementation.
- [ ] Keep DNS/domain reputation and threat-intelligence lookups in user mode; kernel callouts consume compact, expiring, signed policy decisions only.
- [ ] Test IPv4/IPv6, loopback, VPNs, DNS changes, sleep/resume, network transitions, high connection rates, and service/driver restart.
- [ ] Require independent latency, packet-loss, throughput, and connectivity-recovery evidence before enabling enforcement.

**Workstream E — Policy, IPC and response integration**
- [ ] Make the capability registry the source of truth for implemented/supported/registered/running/healthy/enabled/validated state; expose exact enforcement scope and policy revision.
- [ ] Normalize native events into the versioned event schema and correlate them with generation-aware process graph identities.
- [ ] Use the shared policy engine and response coordinator; distinguish proposed, authorized, submitted, completed, and failed actions in APIs and UI.
- [ ] Add bounded queues, backpressure, event IDs, replay protection, deduplication, event-loss counters, reconnect reconciliation, and authenticated named-pipe ACLs.
- [ ] Every kernel block must have a stable reason code, event ID, policy revision, object/process identity, and durable audit record. Surface audit loss explicitly.

**Workstream F — Verification, rollout and release gates**
- [ ] Establish pinned WDK/SDK/toolchain builds for x64, then ARM64 after x64 stability; compile with warnings as errors and run Static Driver Verifier, CodeQL, and applicable driver analysis.
- [ ] Run Driver Verifier in disposable Windows VMs, including Special Pool, pool tracking, I/O verification, deadlock detection, security checks, low-resource simulation, and stress cycles where supported.
- [ ] Build a repeatable matrix for supported Windows versions and profiles; test clean install, upgrade, rollback, reboot, sleep/resume, service outage, driver unload, uninstall, and recovery.
- [ ] Maintain signed test packages and a known-good rollback package. Never test experimental kernel drivers on a primary workstation.
- [ ] Measure boot impact, CPU, nonpaged/paged pool, memory, I/O latency, throughput, network impact, event loss, false positives, bugcheck rate, and recovery time.
- [ ] Stage deployment: internal lab → opt-in pilot → limited production cohort → broader default-on only after exit criteria and rollback drills pass.
- [ ] Obtain the required Microsoft driver signing/attestation and HLK evidence for the distribution model; do not claim certification before it is granted.

**Enforcement milestones**
1. **K0 — Truthful telemetry:** callback registration, event delivery, attribution, health and loss metrics verified on real Windows VMs.
2. **K1 — Safe blocking primitives:** narrowly scoped minifilter/registry test rules with deterministic allow/block outcomes, bounded latency, audit trail, and rollback.
3. **K2 — Policy-backed prevention:** engine-authorized, signed/versioned policies drive selected file and registry blocks; identity and TOCTOU checks enforced.
4. **K3 — Resilience and compatibility:** Driver Verifier, reboot/upgrade/uninstall, service outage, performance and benign application compatibility gates pass.
5. **K4 — Network prevention:** WFP callout independently validated and rolled out separately, with its own emergency-disable path.
6. **K5 — Production rollout:** signed release, pilot telemetry, rollback drill, supported OS matrix, and required Microsoft attestation evidence.

**Hard release gates**
- No unresolved critical/high driver security defect, reproducible bugcheck, deadlock, unbounded wait, or resource leak.
- No enforcement based solely on basename, PID, path string, weak YARA/context signal, or unverified metadata.
- No automatic destructive response from incomplete inspection or stale process identity.
- Every enforcement rule has a threat model, benign regression corpus, false-positive budget, performance budget, audit reason, expiry/revocation path, and rollback test.
- Driver/service failure behavior is documented and tested per operation; no blanket fail-closed policy that can make Windows unbootable or block essential I/O.
- Enforcement remains opt-in until the specific capability passes its own validation gate. A successful build or unit test is not runtime validation.

### 2.5 P2 — Product experience, administration and release engineering

**Goal:** Make the existing protection understandable, supportable, and maintainable.

- [ ] Add a capability registry that distinguishes implemented, supported-on-this-OS, enabled, running, healthy, and validated.
- [ ] Make the status page report actual protection health, monitor health, definition freshness, last successful scan/update, event-loss state, and quarantine status.
- [ ] Improve scan UX with stage, progress, resource usage, cancellation, completeness, and evidence explanations.
- [ ] Improve quarantine UX with original path, hash, detection source, date, integrity, restore eligibility, and confirmation.
- [ ] Organize settings into Protection, Scanning, Threat Intelligence, Quarantine, Exclusions, Notifications, Privacy, Advanced, and Diagnostics; show administrator-locked policy clearly.
- [ ] Add incidents and reports only when backed by durable engine models and real data. Avoid fake live counters or nonfunctional premium toggles.
- [ ] Make CLI and REST responses machine-readable and versioned; document exit codes, permissions, and safe automation patterns.
- [ ] Add clean install, upgrade, downgrade/rollback, uninstall, data migration, and recovery tests on supported Windows and Linux environments.
- [ ] Publish support diagnostics with secrets, tokens, personal paths, and sensitive file content redacted by default.

### 2.6 P3 — Enterprise management and commercial readiness

**Goal:** Build a sustainable commercial product without fragmenting essential endpoint protection.

- [ ] Keep a single local engine and open-source endpoint protection baseline.
- [ ] Build any future management server as a separate trust boundary with tenant isolation, device identity, authenticated enrollment, role-based access, signed policy delivery, audit history, and revocation.
- [ ] Add fleet inventory, central policy, compliance/reporting, deployment controls, and administrative workflows only after local policy and capability models stabilize.
- [ ] Offer paid value through fleet management, enterprise deployment, support/SLA, compliance workflows, and optional hosted threat intelligence.
- [ ] Do not put basic scanning, local quarantine, signed definition verification, or essential real-time protection behind a paywall.
- [ ] Complete legal review of GPL-3.0 obligations, installer/EULA wording, third-party license compatibility, trademark policy, contribution process, and any hosted/commercial service terms. Publish a clear root `LICENSE` and third-party notices.
- [ ] Establish a vulnerability disclosure policy, security contact, supported-version policy, release signing, provenance/attestation, and incident response process.

### Product editions (proposed; validate with users before committing)

| Capability | Community | Professional | Enterprise |
|---|---:|---:|---:|
| Local scanning, signatures/YARA, quarantine | Yes | Yes | Yes |
| Essential real-time protection and signed updates | Yes | Yes | Yes |
| CLI and local API | Yes | Yes | Yes |
| Advanced local reports and guided remediation | Basic | Enhanced | Enhanced |
| Central fleet management and role-based administration | — | Optional/small team | Yes |
| Enterprise deployment, compliance and support SLA | Community | Optional | Yes |
| Hosted intelligence services | Optional | Optional | Managed |

These are packaging hypotheses, not current capability claims. Do not expose a paid feature switch until the underlying feature exists, is tested, and its support boundary is documented.

---

## 2.7 Current Native Integration Status — PR #12

**Tracking branch:** `feat/aggressive-native-integration-phase0`  
**Pull request:** [#12 — Harden native callbacks and connect process lifecycle telemetry](https://github.com/zikani/simple_antivirus/pull/12)  
**Historical snapshot:** 2026-12-17. PR #12 was subsequently merged; see the 2026-12-19 integration update below. Do not use this historical section as the current branch/PR state.

The current PR implements the following integration groundwork:

- Correct registry callback information structures for supported pre-operation classes and explicit registration-failure diagnostics for Object Manager, process, image-load, and registry callbacks.
- A version-2 native wire contract carrying process creation time and parent PID.
- Native process create, image-load, and exit event forwarding into a dedicated service IPC event and the Python process identity tracker.
- PID-plus-creation-time process generation matching to protect against PID reuse and stale lifecycle events.
- File I/O requestor process attribution using the requestor PID and creation timestamp, forwarded alongside file identity.
- Bounded per-process image-load and file-activity histories, correlation counters, protocol documentation, and regression/source-contract tests.

**Readiness is deliberately limited:** this is telemetry and correlation groundwork, not a complete behavioral detection or prevention pipeline. The PR's portable native contracts and compile/lint/security checks have passed on reported CI runs; the WDK build passed on a preceding head. The latest source-contract correction triggered a fresh CI run, so the complete latest-head Python/Windows matrix must be confirmed. Runtime installation, event ordering, registry behavior, service recovery, and Driver Verifier testing in disposable Windows VMs remain outstanding.

Do not describe process-aware file protection, registry enforcement, process-memory scanning, or production kernel enforcement as complete based on this PR alone.

### Next integration sequence after PR #12

1. **Close the validation loop:** finish latest-head CI; review the exact C/Python ABI and message-size limits; test protocol mismatch rejection; then exercise install/load, create/image/exit ordering, PID reuse, file attribution, service disconnect/reconnect, unload, reboot, and Driver Verifier in disposable Windows VMs.
2. **Complete event normalization:** add stable event IDs, monotonic sequence numbers, source and timestamp metadata, normalized file/process/registry event models, bounded queues, backpressure, loss counters, deduplication, and restart reconciliation.
3. **Build the process graph:** retain parent-child relationships by process generation; resolve signer and image file identity in user mode; represent missing/protected metadata as unknown; correlate image loads, file writes, registry operations, and network events without trusting PID alone.
4. **Integrate registry telemetry and policy:** implement an operation-specific, versioned registry event contract and rule schema; begin with audit-only rules for persistence and security-control tampering; test exact path/value matching, process attribution, benign workloads, and false positives.
5. **Connect the authoritative policy engine:** route normalized events through engine-owned policy and evidence models; add deterministic precedence, explainable reason codes, policy revisions, and safe behavior when metadata or collectors are unavailable.
6. **Add a response coordinator in stages:** observe, alert, recommend, then narrowly scoped quarantine/containment only after authorization, identity revalidation, rollback, and audit tests. No default kernel blocking.
7. **Add bounded user-mode process-memory inspection:** separate acquisition from YARA scanning; enforce per-process byte/time limits, cancellation and access controls; report protected, unreadable, skipped, and partial regions as incomplete.
8. **Expose truthful capability health:** publish registration, event-delivery, queue-loss, policy, response, and validation states consistently through service, CLI, and UI.
9. **Release hardening:** measure performance and false positives; validate signed intelligence provenance, update rollback, driver signing/attestation requirements, clean install/upgrade/uninstall, and publish known limitations.

## 3. Priority Engineering Backlog

Work in this order unless a newly discovered critical vulnerability changes the priority:

1. `sentinel/engine/verdict.py` — evidence policy, explanations, and destructive-action boundary.
2. `sentinel/engine/models.py` — complete outcome and inspection-completeness contracts.
3. `sentinel/engine/detection/base.py` — detector identity, trust, budgets, cancellation, health.
4. `sentinel/engine/orchestrator.py` — bounded pipeline, completeness propagation, cancellation, telemetry.
5. `sentinel/engine/api.py` — lifecycle ownership, stable public API, deterministic shutdown.
6. `sentinel/engine/intelligence/definitions.py` and update modules — single source of truth, provenance, migration, rollback.
7. `sentinel/engine/response/quarantine.py` — integrity, idempotency, recovery, restore policy.
8. `sentinel/service/` — API authorization, schemas, rate limits, job lifecycle and recovery.
9. `sentinel/core/realtime.py` — separate monitoring from Qt/UI and add event reconciliation.
10. UI adapters and CLI — truthful capability state, complete outcomes, useful diagnostics.

Each backlog item should be delivered as a small reviewable change with tests and documentation. Avoid combining broad refactors with new detection features in one release.

## 4. Delivery and Validation Policy

- Every roadmap item must use one status: **Not started**, **In progress**, **Implemented not validated**, **Validated**, **Blocked**, or **Deferred**. Record evidence and supported platform/version for every item marked Validated.
- Every feature must state: threat model, user impact, failure mode, permissions required, resource budget, privacy impact, rollback path, and tests.
- Security-sensitive changes require adversarial tests, not only happy-path unit tests.
- A detection release must publish corpus scope, provenance, license/redistribution terms, false-positive results, and known limitations. Never inflate definition counts with duplicates, synthetic indicators, or unverified feeds.
- A platform feature must not be marked supported merely because an import, bridge, mock, protocol schema, or UI control exists.
- No kernel enforcement, PPL, ELAM, AMSI, WFP, or WHQL capability may be advertised as production-ready without its own platform validation evidence.
- Release gates: required tests pass; no unresolved critical/high security issue; upgrade and recovery tests pass; signed artifacts and SBOM are published; docs and known limitations match the shipped build.

## 5. Immediate Next Sprint — Native Integration Continuation (superseded by the 2026-12-19 update below)

Execute these in order; do not skip Windows runtime validation to add more features.

1. **Finish PR #12 validation:** confirm the latest-head Python matrix and Windows native jobs; inspect failures rather than treating infrastructure failures as passing tests. Keep the PR draft until review and validation are complete.
2. **Windows VM acceptance:** test driver/service install and removal, callback registration and teardown, process create/image-load/exit ordering, PID reuse, file requestor attribution, service absence/reconnect, reboot, and Driver Verifier. Record OS build, WDK version, verifier settings, results, and crash artifacts.
3. **Harden event transport:** verify v2 structure sizes and offsets across C and Python, protocol-version rejection, maximum payload/path lengths, malformed message handling, sequence/replay behavior, queue saturation, event loss accounting, and reconnect recovery.
4. **Normalize and correlate events:** define stable event IDs and normalized file/process/registry records; build a bounded process graph keyed by PID plus creation time; correlate parent-child, image-load, and file activity with explicit unknown states for missing metadata.
5. **Implement registry audit policy:** add an operation-specific registry rule schema and connect native observations to the engine in audit-only mode. Start with carefully scoped persistence and security-control-tampering rules; add benign regression workloads before any enforcement.
6. **Unify policy and response:** route native and user-mode events through the authoritative engine verdict/evidence path. Add reason codes, policy revision, identity revalidation, durable audit, and reversible response tests.
7. **Prototype bounded memory YARA:** user-mode acquisition only, with access controls, byte/time budgets, cancellation, partial-read reporting, and a benign memory corpus.
8. **Publish capability health:** expose registration state, event delivery/loss, correlation coverage, policy status, response mode, and validation evidence in CLI/service/UI without claiming untested protection.

**Sprint exit criteria:** latest-head CI is green or every blocker is documented; native runtime scenarios pass in isolated VMs; no unresolved critical driver defect; process/file events are correlated only on matching process generations; registry policy remains audit-only until its false-positive, rollback, and performance gates pass.

**Legacy implementation notes:** The previous expansion roadmap's detailed K1–K5, USB, imported signature formats, and performance work remains useful as a backlog/reference, but its items must be re-evaluated against the current repository before being treated as unfinished work. The completed-baseline section above is the release snapshot; do not infer that every historical roadmap item is complete merely because a related bridge, importer, or contract exists.

---

## 6. Integration Update — 2026-12-19 (Current Planning Snapshot)

This section supersedes older snapshot statements and sprint ordering above where they conflict. It records repository integration progress, not proof of production runtime protection.

### 6.1 Recently integrated work

The following changes are present in the recent repository history and should be treated as implemented integration work, subject to the validation gates below:

- **PR #12:** merged native callback/process lifecycle telemetry work. Its historical description above is retained for context only; it is no longer an outstanding draft.
- **Commit `693c08c`:** CI, security-policy, test-signing and documentation updates.
- **Commit `d5b9020`:** WFP support in CI and installer packaging.
- **Commit `98113c8`:** registry snapshots, rollback commands and process-trust hardening.
- **Commit `20b6c25`:** WFP IOCTL client integration into the Windows service, with corresponding engine/API/CLI/UI management path.

These changes materially advance the native control plane. They do **not**, by themselves, establish that registry callbacks block operations correctly, that the WFP callout enforces packets on supported Windows builds, or that the minifilter is production-safe.

### 6.2 Current readiness ledger

| Capability | Repository status | Required evidence before marking validated |
|---|---|---|
| Process lifecycle and image-load telemetry | Implemented integration | Windows VM event ordering, attribution, PID reuse, loss/reconnect and teardown tests |
| Registry snapshots and rollback | Implemented integration | Exact operation semantics, callback runtime tests, restore correctness and benign workload tests |
| WFP service/IOCTL management path | Implemented integration | Driver/callout runtime tests, IPv4/IPv6 filtering, restart/recovery and connectivity tests |
| WFP network enforcement | Not yet proven | Demonstrate actual classify/block behavior and performance in disposable Windows VMs |
| Minifilter enforcement | Not yet proven | Verify operation coverage, identity checks, callback safety, rollback and Driver Verifier |
| Process trust hardening | Implemented integration | Validate signer/file identity, stale identity handling and adversarial cases |
| Driver signing / HLK / attestation | Pending | Reproducible signed build and required Microsoft validation evidence |

Use the roadmap status vocabulary consistently: **Not started**, **In progress**, **Implemented not validated**, **Validated**, **Blocked**, or **Deferred**. Do not upgrade an item to Validated from source presence, mocks, protocol tests, or a successful compile alone.

### 6.3 Immediate priority order

1. **Restore a green, reproducible CI baseline.** Inspect the latest commit checks and fix genuine failures. Separate infrastructure failures from code failures and record the exact commit, job, and result. No new enforcement scope should be layered onto a failing baseline.
2. **Validate the WFP path end-to-end.** Confirm the packaged driver and service communicate using the intended IOCTL contract; verify driver load/unload, authorization, malformed requests, policy lifecycle, restart behavior and clean uninstall. In an isolated Windows VM, demonstrate actual IPv4/IPv6 classify and block outcomes, then measure throughput, latency, packet loss and recovery. Keep enforcement disabled by default until these gates pass.
3. **Validate registry callbacks and rollback.** Exercise registration and deregistration, supported pre-operation classes, operation-specific matching, value/type/security metadata preservation, rollback across reboot, and service-unavailable behavior. Keep rules audit-only until false-positive and compatibility tests pass.
4. **Validate minifilter behavior.** Test create/write/rename/delete and relevant metadata operations, requestor identity, reparse points, paging I/O, cancellation, teardown and service outage. Run Driver Verifier in disposable VMs; never use a primary workstation for experimental drivers.
5. **Unify native events and policy.** Normalize process, image, file, registry and network events with stable event IDs, monotonic sequence numbers, process generation identity, bounded queues, backpressure, loss counters and reconnect reconciliation. Feed events into the authoritative engine policy/response coordinator.
6. **Complete containment safely.** Implement observe → alert → recommend → opt-in containment. Require fresh process/file identity, authorized policy, durable audit records, explicit action states and tested rollback. Do not add broad process termination or default-deny behavior.
7. **Measure detection quality and compatibility.** Establish labeled benign and malicious corpora; measure false positives, false negatives, scan overhead, event loss, CPU/memory, boot impact and application compatibility. Add PE ML only after a reproducible dataset, feature pipeline, model provenance and evaluation protocol are available.
8. **Release and distribution gates.** Complete clean install/upgrade/rollback/uninstall tests, driver signing and applicable Microsoft attestation/HLK work, SBOM and provenance publication, and clear documentation of supported Windows builds and limitations.

### 6.4 Definition of the next milestone

**Milestone N1 — Validated Windows Native Control Plane**

N1 is complete only when:

- CI is green on the exact release candidate commit, with failures triaged and recorded.
- WFP, registry and minifilter components build reproducibly and their runtime scenarios pass in disposable Windows VMs.
- Driver Verifier and relevant stress/reboot/uninstall scenarios produce no unresolved critical driver defects, reproducible bugchecks, deadlocks or resource leaks.
- WFP enforcement is demonstrated with controlled IPv4/IPv6 test traffic and documented recovery behavior.
- Registry and file enforcement tests demonstrate deterministic allow/block decisions, audit reason codes and rollback.
- Native event delivery, identity correlation, queue-loss reporting and service/driver restart recovery are measured.
- Performance and benign compatibility results are documented; enforcement remains opt-in until each capability independently passes its release gate.

**Explicit non-goals for N1:** adding more signature feeds, expanding archive formats, shipping broad default-deny rules, claiming ELAM/PPL/AMSI production integration, or treating a bridge/IOCTL/API/UI control as proof of active protection.

### 6.5 Competitive parity work after N1

Once native runtime reliability is established, close remaining product gaps in this order:

- **Detection depth:** reproducible PE feature extraction and optional ONNX inference, with model provenance and measured false-positive/false-negative rates.
- **Behavioral prevention:** ransomware-like file activity, persistence changes, suspicious process chains and network correlation, with explainable evidence and conservative response.
- **Threat intelligence operations:** signed source provenance, deduplication, expiry/revocation, license review, update freshness and cache invalidation.
- **Engine maturity:** detector isolation/resource budgets, complete scan accounting, archive/parser fuzzing and robust recovery.
- **Commercial readiness:** GPL-3.0 compliance, third-party notices, vulnerability disclosure, release signing, support policy and optional fleet-management trust boundary.

Parity estimates in discussion are directional only; do not encode them as release metrics. Use reproducible functional tests and independent detection/compatibility benchmarks instead.


## 7. File-by-File Competitive Review and Integration Plan — 2026-12-19

The detailed source mapping and phased implementation gates are maintained in [docs/FILE_BY_FILE_COMPETITIVE_REVIEW.md](docs/FILE_BY_FILE_COMPETITIVE_REVIEW.md). This review compares Sentinel's current source tree with independently reviewed reference architectures, separates source-level capability from runtime proof, and prioritizes Windows event-pipeline validation before widening enforcement. The required sequence is: evidence baseline; native event pipeline; registry; file-system enforcement; process/memory; WFP network; detection parity; commercial readiness. Do not infer protection from a driver, service, bridge, rule count, or UI control existing in source. All enforcement remains gated on isolated Windows VM evidence.


## 8. Commit `7697abf` — Filesystem Contracts and YARA Reliability Update

The 2026-12-19 update adds seven filesystem operation contracts (create, write, set-information, rename, delete, cleanup and image-execution intent), namespaced YARA rule loading with per-rule failure accounting, stronger process reputation inputs, safer WFP attribution, and additional incident correlation. Treat filesystem contracts as **implemented, not runtime validated**: they describe policy/operation expectations but do not prove that the minifilter callbacks deliver every event or enforce a decision.

### Required follow-up gates

1. Restore green CI on the exact head: fix lint failures, investigate pytest failures across supported Python/OS jobs, and repair the WFP WDK build.
2. Map every filesystem contract to a real minifilter pre/post callback and document unsupported operations explicitly.
3. Prove native event delivery from callback to service to engine, including process-generation and file identity, queue-loss accounting, backpressure and reconnect recovery.
4. Keep filesystem policy audit-only until Windows VM tests cover create/write/rename/delete/image execution, paging I/O, reparse points, alternate streams, service outage and timeout behaviour.
5. Validate YARA source/compiled rule loading, namespace isolation, failed-rule reporting, update provenance and process-memory coverage.
6. Run Driver Verifier, stress, reboot, upgrade and uninstall tests in disposable Windows VMs before enabling blocking.

**Next implementation target:** fix CI first, then connect the filesystem operation contracts to actual minifilter callbacks and the native service event pipeline. Do not widen kernel enforcement until the end-to-end path is demonstrated and recoverable.


## 9. Implementation Update — Native Integration P0/P1

**Working branch:** `feat/native-integration-p0-ci-and-fs-pipeline`  
**Base:** commit `7697abf`  
**Status:** implementation in progress; CI/runtime validation pending.

### Completed in this implementation branch

- Fixed `ProcessReputation.to_dict()` by importing `dataclasses.asdict`; added a regression assertion covering serialized process identity and reasons.
- Fixed the WFP driver's callout GUID definitions by including `initguid.h` before the WFP kernel headers. The prior CI link failure reported unresolved V4/V6 callout GUID symbols.
- Added a distinct minifilter write operation identifier without renumbering existing protocol values.
- Added a post-write callback that emits bounded write telemetry only after successful writes with non-zero byte counts; existing pre-write self-protection remains in place.
- Updated the minifilter operation registration to pair the write pre/post callbacks.
- Updated event normalization to classify native `write` operations as file modifications.

### Remaining gates before merge

1. Run Ruff and the targeted process-reputation tests.
2. Run native minifilter contract tests and WDK builds; confirm WFP GUID link fix on the Windows runner.
3. Run the full Python matrix. The previous run also crashed in the Qt sidebar animation test on Linux and failed during the corresponding UI test path on Windows; investigate separately rather than masking it.
4. Verify native event mapping for operation value 11 from driver protocol through service IPC to `NormalizedEventType.FILE_MODIFIED`.
5. In a disposable Windows VM, verify write events for ordinary files, paging I/O exclusion, service disconnect, ring overflow and teardown. Keep enforcement audit-only.

**Do not claim production write enforcement.** This change adds write telemetry, not a new block decision path. No kernel runtime test has yet been performed by this branch.


## 10. CI Remediation — PR #13

The first CI run for the native write-telemetry integration exposed the following defects, now addressed in the branch:

- Added a forward declaration for the minifilter metadata recorder so the write post-operation callback compiles with the WDK's strict C diagnostics.
- Scoped the WFP metrics test variable to the non-Windows branch where it is exercised, avoiding MSVC C4101 under warnings-as-errors.
- Marked temporary-directory path strings as security-analysis indicators (not filesystem destinations) for Bandit's B108 rule; no temporary file creation behavior was changed.

Remaining verification:
- Re-run both Python versions on Linux and Windows; the initial Linux runs terminated in a Qt-related native segmentation fault after the signature database tests, so this remains an open failure until reproduced and resolved.
- Re-run the WDK build and full Bandit scan to confirm the source-level fixes.
- Keep the PR open and do not claim CI green until every required job completes successfully.


### CI follow-up — Linux/Windows matrix

- Corrected the process-reputation temporary-path indicator expression so the Bandit suppression is a trailing comment on the generator clause, not a colon/statement terminator.
- The prior CI attempt was cancelled while the Windows WDK dependency restore was running; that cancellation is not a build result.
- Revalidation must cover Linux and Windows Python 3.11/3.12, native service/minifilter contracts on both operating systems, the WDK driver build, Ruff, and Bandit. No platform is considered green until its current-head job completes successfully.


## 11. CI Remediation — Sidebar Qt crash

- Removed the QPropertyAnimation-based sidebar width transition after the latest Linux and Windows Python 3.11/3.12 jobs all reproduced a native Qt segmentation fault while processing sidebar resize events.
- Sidebar collapse/expand now applies the target width synchronously and restores labels in the same transition. This deliberately trades the cosmetic 220 ms animation for deterministic cross-platform behavior; no animation is reported as active.
- Updated the sidebar regression test to assert immediate collapsed/expanded widths and navigation-label state instead of pumping Qt's animation event loop.
- Latest validation before this change: Linux Python 3.12 passed; Linux Python 3.11 and both Windows Python versions failed in the sidebar animation test. Native service/minifilter contracts, both WDK driver builds/packages, Ruff, Bandit, definitions validation, and SBOM generation passed.
- **Pending:** rerun the complete Linux/Windows matrix against this fix. Do not mark PR #13 CI-green until all required jobs pass.

---

## 12. Kernel Integration — Stability & Reliability Audit

**Scope:** `native/sentinel_minifilter/`, `native/sentinel_wfp/`, and `native/sentinel_service/`.  
**Goal:** Make the native driver stack predictable in production before adding enforcement capability. Kernel callbacks must be bounded, non-deadlocking, resource-safe, and recoverable. For file-system operations in this milestone, service/cache failure must degrade to the documented safe allow/audit behavior; do not convert missing evidence or timeouts into an accidental deny.

### 12.1 Audit findings to reconcile against source

These are audit observations to verify against the exact implementation commit before closing; they are not automatically proof of a runtime defect.

| # | Finding | Location | Required disposition |
|---|---|---|---|
| KSA-1 | The documented minimal operation footprint lists create, set-information and cleanup, while the minifilter also registers write pre/post callbacks. | `minifilter.c:840–847,1156`; `DRIVER_REQUIREMENTS.md` | Document write registration and its self-protection rationale; subject it to the same IRQL, non-blocking and <=250 ms callback budget review, or narrow its scope. Add a write-latency test. |
| KSA-2 | Threat-model and requirements documents describe reference-counted Filter Manager stream/instance contexts, but the audited `minifilter.c` had no `FltAllocateContext`/`FltReleaseContext` calls. | `minifilter.c`, `THREAT_MODEL.md`, `DRIVER_REQUIREMENTS.md` | Decide whether `SentinelMfVerdictCache` replaces Filter Manager contexts. If so, document cache lifetime, eviction and locking and remove stale context claims. If contexts are required, track their absence as an implementation gap. |
| KSA-3 | The audit counted 26 lock/synchronization sites and 6 `ExAllocatePool2` sites. | `minifilter.c` | Inventory every synchronization site and identify the protected state, IRQL, hold-time bound, pairing, and whether any pageable operation can occur while held. Counts are audit prompts, not correctness conclusions. |
| KSA-4 | Four `FltGetFileNameInformation` call sites require release-path verification. | `minifilter.c:168,634,717,801` | Prove every successful acquisition is paired with exactly one `FltReleaseFileNameInformation` on every exit path, including early returns and fail-open branches. Prefer a single cleanup path. |
| KSA-5 | Minifilter INF altitude is still a placeholder. | `sentinel_minifilter.inf.in` | Keep distribution blocked until the appropriate altitude is assigned through the supported Microsoft process and signing requirements are met. |
| KSA-6 | Default mode is `SENTINEL_MF_MODE_TELEMETRY_ONLY`; controlled enforcement is gated. | `minifilter.c` | **Pass / preserve:** telemetry-only remains the default. Do not regress this safety default. |

### 12.2 Required static audit tasks

- [ ] **Lock audit ledger:** record all 26 (or current-source recount) synchronization sites: protected structure, lock type, maximum hold time, IRQL at acquire/release, pairing, and whether allocation, logging, file-name lookup, or other pageable/blocking work occurs while held. Any pageable operation under a spinlock is a release-blocking defect.
- [ ] **File-name reference audit:** verify all four audited name-information acquisitions release on every path; add tests or static assertions where practical.
- [ ] **Context/cache design reconciliation:** make the source, `THREAT_MODEL.md`, and `DRIVER_REQUIREMENTS.md` describe one implemented lifetime/ownership model.
- [ ] **Write callback review:** document `SentinelPreWrite`/`SentinelPostWrite`, IRQL constraints, self-protection rationale, bounded work and <=250 ms deadline. Add a dedicated latency/timeout test.
- [ ] **Fail-open fault injection:** at every verdict-cache and Filter Manager port decision point inject disconnected service, cold/expired cache, timeout and allocation failure. Verify bounded completion and the documented ALLOW/AUDIT_LOG fallback; never wait indefinitely or accidentally interpret `STATUS_UNSUCCESSFUL` as a deny.
- [ ] **Pool and ownership audit:** check every allocation result, matching free, tag, ownership transfer, reference count and teardown race. Exercise allocation failure at each allocation site.

### 12.3 Native stability test matrix

| Category | Test | Acceptance evidence |
|---|---|---|
| Lifecycle | Install/load/uninstall/reinstall loop (20 iterations) | No handle, registration or pool-tag growth; compare `!poolused` before/after |
| Lifecycle | Driver Verifier: Special Pool, IRQL checking, force-pending-I/O and relevant verifier options | Zero unresolved verifier violations |
| Lifecycle | Stop service during file writes and quarantine operations | Driver remains stable; callback behavior is bounded and follows documented fail-open policy |
| Recovery | Crash/restart service while driver remains loaded | Port reconnect within documented 5000 ms timeout; event loss stays within ring-buffer bounds and is reported |
| Concurrency | Parallel create/write/rename storm while switching TelemetryOnly and ControlledEnforce | No deadlock, double-free or cache corruption; mode transitions are race-safe |
| Resource limits | Inject `ExAllocatePool2` failures and non-paged-pool pressure | All sites check failures; no null dereference; safe fallback |
| Performance | Sustained large-file copy, archive extraction and repository build with driver attached/detached | Record throughput, latency, CPU and memory overhead; feed the existing performance/false-positive release gate |
| Compatibility | Windows Defender passive/coexistence configuration and one other EDR in isolated VM | No filter/handle starvation or unexplained event-log errors |
| Protocol | Malformed, truncated and oversized IOCTL/Filter Manager messages | Bounded rejection with diagnostic reason; no out-of-bounds read or unbounded allocation |
| Uninstall | Interrupt installer/uninstaller during each stage; reboot and retry | Recovery to known-good state; no orphaned driver/service registration |

Reuse `lab_vm_verify.ps1` and `wfp_lab_verify.ps1` as the starting point. Extend existing native contract tests rather than creating a competing test harness.

### 12.4 Sequencing and exit gate

1. Reconcile operation/documentation and context/cache findings.
2. Complete lock, reference, pool and ownership audits.
3. Prove fail-open behavior with fault injection.
4. Implement the VM/CI test matrix and collect reproducible evidence.
5. Only after all preceding gates pass, resume staged TelemetryOnly → AuditOnly → ControlledEnforce rollout.

**Exit criteria:** no unresolved critical lock/lifetime/resource defect; all callback paths have bounded behavior and documented fallback; Driver Verifier and lifecycle stress pass in disposable VMs; measured performance and compatibility evidence is recorded. No production enforcement claim from source presence or contract tests alone.

---

## 13. Kernel Enforcement Logic & Windows Security Center Integration Plan

**Dependency:** Section 12 (Kernel Stability & Reliability Audit) must pass first. The Microsoft signing/certification workstream in the existing roadmap remains a separate prerequisite for distribution.

### 13.1 Enforcement architecture and current boundary

The registry-protection path's existing `ControlledEnforce` structure is the reference pattern to review: check the active mode, exempt system/self-protection identities, update the relevant counter under the correct synchronization, and return a deterministic allow/deny status. Re-verify the current implementation before treating this as validated.

File-open blocking has a higher compatibility and availability risk than registry denial. It must be separately gated and must not inherit registry enforcement merely because a shared mode flag is enabled.

### 13.2 File-open enforcement requirements

- [ ] **Independent surface controls:** introduce separately controllable registry and file-open enforcement states (for example, `ENFORCE_REGISTRY` and `ENFORCE_FILEOPEN`). A file-open rollback must not disable or silently alter registry protection.
- [ ] **Strong verdict and identity:** deny only on a fresh, authoritative `MALICIOUS` verdict from the user-mode engine, retrieved from `SentinelMfVerdictCache`, with TOCTOU identity revalidation at decision time. Bind at minimum volume serial, file ID, size and modification time; document limitations and any stronger available identity.
- [ ] **Create-path-only initial prototype:** evaluate denial at the supported create/post-create stage using the documented Filter Manager cancellation mechanism (including `FltCancelFileOpen` where its contract applies). Do not add write/cleanup denial as a shortcut; avoid partial-write corruption.
- [ ] **Hard allow-list first:** system processes (PID <= 4), Sentinel's own service identity, paging files, and documented critical metadata/vault/database paths short-circuit to ALLOW before cache consultation. PID alone is not a durable identity; use process-generation identity where available.
- [ ] **Bounded decision deadline:** preserve the <=250 ms cache decision budget. A cache miss requiring service round-trip must not hold a filesystem caller indefinitely; timeout/unavailable service resolves to the documented ALLOW/AUDIT_LOG fallback.
- [ ] **Durable deny evidence:** every deny must have a durable `ResponseAuditLog` record containing the exact verdict, identity evidence, policy revision and reason. Audit failure behavior must be explicitly defined and tested; never silently issue an unexplained deny.
- [ ] **Offline kill-switch:** provide a local, authenticated/restricted policy mechanism to force TelemetryOnly without network or service dependency. Test it during boot-time failure and service outage; define precedence and tamper protection.
- [ ] **Reversibility:** define how a mistaken deny is rolled back, how the user recovers in safe mode, and how policy/driver versions return to last-known-good.

### 13.3 File-open enforcement rollout gates

1. Section 12 stability audit is green.
2. Run file-open AuditOnly in a defined dogfood soak; compare would-block events with known-good package managers, compilers, installers, build tools and system workloads.
3. Run the labeled benign regression corpus specifically through the file-open policy path.
4. Repeat Defender and third-party EDR coexistence tests with the opt-in enforcement path enabled in disposable VMs.
5. Validate kill-switch, signed policy rollback, upgrade, recovery and uninstall.
6. Only then consider staged opt-in rollout; default-on requires a separate release decision and evidence.

### 13.4 Windows Security Center (WSC) integration state machine

Implement the safe, testable state-management layer in `sentinel/engine/integrations/windows_security_center.py`, extending the existing read-only bridge:

`not_registered → pending → registered → health_reporting → deregistering`

- [ ] Registration state must be derived from observed system state, not a hardcoded success flag.
- [ ] Health-gate any registered/healthy state on current definitions, a running real-time monitor, and a loaded/responsive driver with the Section 12 fault-injection and recovery checks satisfied.
- [ ] Implement and test deregistration/orphan detection on uninstall and service stop.
- [ ] Add transition tests, partial-failure tests and restart reconciliation tests.
- [ ] Keep the actual WSC write operation behind a named, unimplemented interface (for example, `_write_wsc_registration()`) until an explicitly reviewed, Microsoft-sanctioned integration path is established. Do not implement a mechanism whose effect is to suppress or disable another security product without verified replacement-protection and platform authorization.

---

## 14. General AV Stability, Performance & Completeness Audit

**Scope:** `sentinel/engine/`, `sentinel/core/`, `sentinel/service/`, `sentinel/cli/`, and `sentinel/ui/`. This is a source-audit backlog; confirm each observation against the current head before changing implementation.

### 14.1 Findings and required work

| # | Finding | Location | Required action |
|---|---|---|---|
| AVS-1 | `ScanCache._connect()` reportedly opens a new SQLite connection per call, with instance-wide RLock held across connection/query/close. | `sentinel/engine/scanning/cache.py` | Measure contention and connection overhead. Evaluate a per-thread or safely serialized long-lived connection strategy; do not share SQLite connections across threads unless configured and synchronized correctly. Narrow lock scope only where transaction and connection semantics permit. |
| AVS-2 | No `PRAGMA journal_mode=WAL` was found in the audited engine tree. | SQLite stores, including definitions | Inventory every database opened concurrently by multiple processes. Enable WAL where appropriate, with migration, filesystem compatibility, checkpoint and recovery tests; do not blindly apply it to every DB. |
| AVS-3 | Test/source file ratio was 60/131 in the audited snapshot. | Repository inventory | Replace file-count inference with measured line/branch coverage, test quality and least-covered-module reporting. |

### 14.2 Performance and stability passes to preserve

- **Archive resource budgets — pass to preserve:** shared `ResourceBudget` limits (audited as depth 3, 250 entries, 64 MiB expanded bytes, 50x compression ratio and wall-clock timeout) are a security control. Keep them centralized and regression-tested.
- **Bounded worker queues — pass to preserve:** the async batch pipeline's bounded queues provide backpressure. Add production-visible queue-full/backpressure counters through the existing health/telemetry path.

### 14.3 Partial implementation and completeness checks

- [ ] **7z unsupported branches:** for unsupported codec IDs, external folder streams, multi-coder pipelines and external filenames in `sevenzip_plugin.py`, assert the final file outcome is `unsupported` or `incomplete`, never `clean`.
- [ ] **Native transport implementations:** enumerate every concrete `NativeServiceTransport` subclass and verify it implements connect, close and exchange; instantiate and exercise each concrete transport in tests.
- [ ] **Exception hygiene:** preserve lint rules preventing bare `except:` and silent `except Exception: pass` patterns in security-sensitive engine/service paths.
- [ ] **P0 cache correctness:** combine connection/concurrency work with cache binding to definition epoch, detector version and policy revision. Never cache incomplete, failed, cancelled or untrusted outcomes as clean.

### 14.4 Implementation sequence

1. Profile `cache.py` connection lifecycle, lock contention and p50/p95/p99 lookup latency under concurrent readers and invalidation.
2. Implement the safest connection ownership strategy and test N concurrent readers plus invalidation; assert no database-lock errors and record before/after latency.
3. Audit SQLite stores (`definitions.py`, `quarantine.py`, `audit.py`, `tamper.py`) for actual multi-process access; add WAL selectively with cross-process read/write, checkpoint and crash-recovery tests.
4. Add one explicit final-outcome test for each unsupported 7z branch.
5. Verify concrete native transport overrides and test all contract methods.
6. Run `pytest --cov=sentinel --cov-report=term-missing`; record total coverage and the least-covered security-critical modules.
7. Expose bounded-queue saturation/backpressure metrics in ProtectionHealth and production diagnostics.

---

## 15. Virus Definitions — Quality, Lifecycle, False-Positive Control & Expansion

**Scope:** `data/signatures.json`, `sentinel/engine/intelligence/`, `scripts/update_ioc_definitions.py`, `scripts/validate_definitions.py`, and consumers under `sentinel/engine/detection/`.

### 15.1 Existing implementation to reconcile with roadmap

The audit reports that the current `DefinitionStore` already supports expiry, supersession and provenance checks; the validator enforces inventory floors, rejects trivial SHA-256 entries and compiles YARA rules; and the ingestion script fetches multiple established IOC sources. These are reported existing capabilities, not items to reimplement blindly.

- [ ] Reconcile the P0 intelligence-store checklist against the actual `definitions.py` schema and import/update path. Mark implemented controls accurately and list only verified gaps.
- [ ] Specifically verify whether per-entry license/redistribution metadata is actually stored, validated and retained through import/export. A source name or documentation attribution is not a license record.
- [ ] Update the ingestion script docstring and source documentation so they enumerate the actual maintained fetchers and their license/attribution obligations.
- [ ] Verify contextual indicators use the same expiry, supersession, revocation and provenance lifecycle as hashes/YARA where appropriate.

### 15.2 YARA structural quality and false-positive controls

The prior audit sampled short-string rules and found that the sampled rules combined generic strings with multi-condition logic. Preserve this pattern as an enforceable quality gate rather than relying on convention.

- [ ] Add structural linting in `validator.py` for rules that can match on one generic/short string alone, or on an unrestricted set of short strings. Require an explicit verified-review status and human rationale for exceptions.
- [ ] Test the linter against known-safe multi-indicator rules, deliberately broad rules, malformed conditions and explicitly reviewed exceptions.
- [ ] Add per-rule false-positive telemetry against the labeled benign corpus. Auto-flag for human review when a rule exceeds the documented threshold; never auto-disable rules solely from a noisy metric.
- [ ] Distinguish verified malware-family/signature hits from contextual or behavioral hits in UI, reports and audit records, with evidence strength and provenance visible to users.

### 15.3 Contextual indicator evidence and benign corpus

- [ ] Enforce `WEAK_CONTEXT` for contextual indicators at the data/schema validation layer, not solely by detector convention. Require review and rationale for any exception.
- [ ] Expand the benign corpus with legitimate administration/IT tools, remote-management agents, NSIS/Inno installers, CI/build scripts, PowerShell modules and developer tooling that legitimately use encoded commands, base64 decoding or expression evaluation.
- [ ] Run corpus regression through both detection and response-policy paths. Context-only evidence must not independently cause destructive remediation or kernel denial.
- [ ] Report corpus scope, sample provenance, coverage and limitations; do not claim zero false positives from an unpublished or unrepresentative corpus.

### 15.4 Definition-feed quality and expansion

- [ ] Produce per-source deduplication/overlap reports: total entries, unique contribution, duplicates, rejected entries and source freshness.
- [ ] Track newest-entry age and recent additions per source; publish freshness alongside inventory counts in release notes.
- [ ] Evaluate a behaviorally distinct, reviewed community YARA source only after current ingestion, validation, provenance and license gates are complete. Imported rules must pass the same compile and structural lint as first-party rules.
- [ ] Preserve source attribution, license terms, rationale, timestamps, expiry and supersession metadata through every ingestion and release path.
- [ ] Measure intelligence quality by unique, fresh, validated coverage and regression outcomes—not raw record count.

### 15.5 Sequencing

1. Reconcile existing DefinitionStore and validator capabilities with P0 checklist; verify license metadata.
2. Add YARA structural lint and tests.
3. Enforce contextual evidence-strength and lifecycle constraints.
4. Expand benign regression coverage and per-rule false-positive telemetry.
5. Add source overlap and freshness reporting.
6. Only then evaluate behaviorally distinct new feeds under the same quality, license and provenance gates.

---

## 16. Integrated Execution Order — Stability Before Capability Expansion

The additions in Sections 12–15 are one coordinated audit programme. Resolve shared files once and avoid parallel refactors of the same locking, cache or policy code.

1. **Source reconciliation:** verify all audit findings against the current commit; reconcile docs with actual callbacks, context/cache design, definitions schema and transport implementations.
2. **Kernel static safety:** complete lock/IRQL, file-name reference, pool ownership and write-path review.
3. **Kernel fault injection:** prove bounded fail-open behavior for service loss, cache miss/expiry, timeout and allocation failure.
4. **User-mode cache/database stability:** profile connection ownership and concurrency; implement selective WAL and cache invalidation correctness.
5. **Inspection completeness:** make every unsupported archive/parser path return unsupported/incomplete rather than clean; verify scan exceptions preserve incomplete/error state.
6. **Intelligence quality gates:** license metadata, YARA structural lint, contextual evidence enforcement, benign corpus and feed freshness/overlap reporting.
7. **CI and Windows VM harness:** extend existing scripts and contract suites; run Driver Verifier, lifecycle, concurrency, compatibility and performance scenarios.
8. **AuditOnly soak:** collect would-block telemetry and false-positive evidence on real benign workloads.
9. **Controlled enforcement:** only after all prior gates are green, enable narrowly scoped opt-in file-open enforcement with independent controls, durable audit, offline kill-switch and rollback.
10. **WSC integration state management:** complete and test read/state/health/deregister lifecycle; keep any write-registration operation unimplemented until an approved platform path is established.

**Global rule:** no new kernel enforcement surface, broad detection expansion or default-on prevention work should jump ahead of the stability, completeness, false-positive, recovery and platform-validation gates above. Update this roadmap with exact commit/CI/VM evidence and supported OS/build versions whenever an item changes status.



---

## 17. DefinitionStore Authority, Pipeline Reliability & Regression Evidence

**Implementation baseline:** commits c321675 through c4e2991. This section records code changes separately from CI/runtime evidence; do not mark validation complete until the relevant jobs pass.

| Priority | Work item | Implementation status | Verification |
|---|---|---|---|
| P0 | DefinitionStore authoritative reads | Implemented: hash, YARA, indicator, behavioral and file-priority read paths do not fall back to stale compatibility rows when a store is attached. | Regression test seeds stale legacy rows and asserts they remain invisible. |
| P0 | DefinitionStore authoritative mutations | Implemented: version, hash additions/revocation, indicator additions, YARA additions, priorities, behavioral signatures and JSON baseline imports route to DefinitionStore when attached. | Mutation regression test exercises supported write APIs and verifies immediate read-through. |
| P0 | Quarantine restore and rollback | Implemented: restore audit failure rolls back the newly installed destination, restores a pre-existing destination on overwrite, returns the entry to its previous state, and retains the verified vault payload. | Tests cover normal and overwrite rollback when audit persistence fails. |
| P1 | Detector executor shutdown and hung-worker recovery | Implemented: GC wake-up retries bounded sentinel insertion while respecting a one-second finalizer deadline; workers also observe the stop event after finishing work. | Test covers hung detector rejection, recovery after release, shutdown and post-shutdown rejection. |
| P1 | Pipeline routing across PE, ELF, documents and scripts | Implemented regression coverage for each specialized static capability and an unrelated-format exclusion. | Routing test exercises magic bytes, file types and extensions. |
| P1 | CLI JSON envelope compatibility | Existing versioned envelope coverage retained for both version --json and scan --json. | CI test verifies schema ID, schema version, command and scan summary. |
| P2 | Scan performance after pipeline extraction | Added a deterministic 32-file smoke benchmark reporting files/second and per-file p50/p95 latency in pytest output. | Capture the CI metric line and retain it as the first post-extraction baseline; compare future changes on the same runner class. |

### Validation gate

- [ ] Focused regression suite passes on Linux and Windows.
- [ ] Ruff, bytecode compilation, Bandit and dependency audit pass.
- [ ] Full Python suite passes on supported Python versions.
- [ ] Native contract and WDK jobs remain green.
- [ ] Capture the SENTINEL_PIPELINE_PERF metric from CI; do not claim a performance improvement without a comparable pre-extraction baseline.

**Safety note:** DefinitionStore remains authoritative only when explicitly attached. Legacy SQLite behavior is preserved for installations that have not migrated. Do not write to the compatibility database and then expect those writes to affect scans when DefinitionStore is active.


## 18. Phase 1 Implementation — Detection Evidence and Definition Quality

**Working branch:** `phase1-detection-evidence`

### 18.1 Implemented in this phase slice

- [x] Extend `DetectionEvidence` with detector ID/version/trust, confidence, validation tier, definition ID, and reference fields while keeping defaults backward-compatible.
- [x] Add a provenance-completeness property that refuses to call evidence complete when detector trust is unknown.
- [x] Preserve provenance in verdict summaries, scan-result serialization, persistent cache serialization, and extracted archive-member evidence.
- [x] Populate detector identity and explicit built-in trust across PE, ELF, document, script, signature, ClamAV, heuristic, similarity, and ML evidence producers.
- [x] Populate definition provenance and lifecycle metadata from exact SHA-256 matches and YARA rule definitions.
- [x] Enforce detector trust, review status, revocation, expiry, confidence, and validation-tier gates before definition-backed strong/definitive evidence can produce a MALICIOUS verdict or authorize automatic quarantine/deletion. Untrusted claims remain visible as review-only suspicious evidence.
- [x] Refine evidence de-duplication so repeated reports for the same detector/definition/provenance collapse, while distinct definition IDs or sources remain independently visible.
- [x] Keep structural YARA lint findings in the inventory report's warning channel; `--strict-lint` fails on those findings. Syntax and required provenance validation remain hard errors.
- [x] Add a stable content digest over definition content and lifecycle metadata, invalidated by hash, YARA, contextual-indicator, version, and key-revocation mutations; use it in the orchestrator's scan-cache key.
- [x] Preserve all new evidence fields through cache round trips and invalidate cached verdicts on the bumped verdict-policy version.
- [x] Add regression coverage for trusted/untrusted/expired/low-confidence definitions, detector trust, response-action refusal, conflicting and weak signals, cache provenance, archive provenance, recursive archive budgets, and definition-content fingerprint changes.
- [x] Add an end-to-end scan/cache/restart test proving same-version, same-count definition replacement invalidates old results and the final cache entry remains reusable after restart.
- [x] Reuse the benign artifact corpus regression suite for executables, scripts, documents, and nested archives; weak/contextual-only evidence remains non-destructive.
- [x] Verify the YARA detector reports a disabled state when yara-python is unavailable; existing detector tests cover invalid-rule isolation and valid compilation when available.
- [x] Make YARA reloads content-digest aware rather than version-only; verify the DefinitionStore digest before and after compiling and retain the previous compiled ruleset if definitions change repeatedly during reload.
- [x] Refresh YARA rules for file and buffer scans after same-version, same-count rule replacement; add a regression test proving the replacement rule is immediately active.
- [x] Preserve high-confidence classification for verified high-severity YARA definitions that predate explicit confidence metadata; leave unreviewed/experimental rules at unknown confidence so they remain review-only.

### 18.2 Remaining Phase 1 release gates

- [ ] Run the focused engine/intelligence/archive tests, Ruff, security checks, and full Linux/Windows CI on the final PR head; resolve every failure.
- [ ] Perform a concurrency/soak test around live definition updates to verify detector reload and cache invalidation are atomic from the scanner's perspective. Until that gate passes, do not claim live-update atomicity.
- [ ] Review final CI artifacts and confirm the same-version definition replacement/restart test passes on both Windows and Linux.


**Safety gate:** This implementation adds provenance and stronger YARA quality checks but does not change the automatic-quarantine threshold or enable kernel enforcement. Do not mark Phase 1 complete until the remaining trust-policy, detector-coverage, cache-invalidation, false-positive, and cross-platform test gates pass.


## 19. Phase 2 Implementation — Stability and Inspection Completeness

**Working branch:** `phase2-stability-hardening`  
**Baseline:** merged Phase 1 head `0be8e879ea94a6a78418914ccf454c1f44a59768`.

### 19.1 Phase 2 execution order

Phase 2 hardens correctness and recovery before expanding prevention capability. Work is split into small, independently testable slices:

1. **Inspection completeness:** ensure unsupported archive structures and parser branches cannot produce a clean result.
2. **Native source reconciliation:** maintain an auditable lock/IRQL, allocation ownership, callback and file-name reference ledger; correct documentation only where source proves it.
3. **Native fault-injection contracts:** cover service disconnect, cache expiry/miss, timeout and allocation failure with bounded fail-open behavior.
4. **User-mode cache concurrency:** measure and test connection ownership, concurrent lookups, invalidation, recovery and shutdown before changing SQLite strategy.
5. **Definition and parser lifecycle:** verify every scan result carries complete/incomplete state and that unsupported formats never enter clean cache paths.
6. **Cross-platform and VM evidence:** run Linux/Windows CI and record VM-only Driver Verifier, lifecycle, coexistence and soak gates separately.

### 19.2 Implemented in the first Phase 2 slice

- [x] Unknown 7z header sections now raise an explicit unsupported-parser result instead of silently terminating header parsing.
- [x] A 7z archive declaring non-empty entries without supported stream metadata is marked partial/unsupported rather than returning an apparently complete empty result.
- [x] Added an end-to-end regression test with valid 7z CRCs proving an unknown header section maps to `FileOutcome.UNSUPPORTED` and `inspection_complete == False`.

- [x] Corrected the new unknown-header regression fixture to construct actual binary 7z bytes (the first CI run exposed an escaped-literal fixture bug; all four Python matrix jobs hit the same assertion).
- [x] 7z Copy streams now require an exact packed/unpacked size match.
- [x] 7z LZMA1/LZMA2 streams now require both the declared decoded size and a completed decompressor stream; truncated streams are rejected as malformed/incomplete.
- [x] Added direct regression tests for short Copy data and truncated LZMA2 data.
- [x] Added truncated LZMA1 regression coverage as well as LZMA2, including the requirement that the decompressor reaches end-of-stream.
- [x] Validate 7z pack-stream, folder unpack-size, coder input/output, and substream metadata consistency before iterating archive entries.
- [x] Reject unsupported multiple packed-stream layouts and file-entry/substream count mismatches rather than silently omitting entries.

- [x] ScanCache connection lifecycle now uses a generation counter: close/corruption recovery invalidates thread-local handles owned by other threads, and each owner replaces its stale handle on next access.
- [x] Added a cross-thread close/reopen regression test to ensure worker threads do not reuse stale SQLite connections after cache shutdown.

### 19.3 Remaining Phase 2 gates

- [x] Added final-outcome end-to-end regression coverage for unsupported 7z codec IDs (`0x040202`), external folder streams (`external=1`), multi-coder pipelines (`num_coders=2`), and external filenames (`prop_id=0x11`, `external=1`) in `tests/scanning/test_rar_and_7z_archives.py` (all assert `FileOutcome.UNSUPPORTED` and `inspection_complete is False`).
- [x] ARJ parsing now rejects truncated block signatures, invalid block signatures, extended headers past EOF, invalid `first_hdr_sz`, and archives missing the end marker.
- [x] LZH parsing fixed the `b"\\x00"` end-marker bug (`b"\x00"`), rejects invalid header sizes (`hdr_sz + 2 < 21`) and truncated headers, and verifies the end marker.
- [x] Audited and hardened remaining archive plugins (`rar_plugin.py`, `cab_plugin.py`, `tar_plugin.py`, `pkg_plugin.py`, `pyinstaller_plugin.py`, `office_plugin.py`, `chm_msi_plugin.py`, `installer_plugin.py`, `onenote_plugin.py`) so missing end markers, unknown block types, multi-volume/orphaned CAB folders, truncated streams, trailing headers, and inspection caps set `partial_scan=True` and append `uninspected_reasons`. Verified by `tests/scanning/test_legacy_archive_completeness.py` (12/12) and `tests/scanning/test_rar_and_7z_archives.py` (11/11).
- [x] Native post-operation callbacks now return without touching callback data during Filter Manager draining or above `APC_LEVEL`; this protects PostCreate's directory/query/name APIs and the write/rename/cleanup telemetry paths.
- [x] Worker-thread object-reference failure now signals stop and joins the already-created system thread through its still-open kernel handle before unload proceeds.
- [x] Added a source-level regression test requiring draining and IRQL guards before work in all four post-operation callbacks.
- [x] Reconciled native callback/lock/IRQL and name-reference ledger against `native/sentinel_minifilter/src/minifilter.c`: **28** paired `ExAcquireFastMutex`/`ExReleaseFastMutex` sites (`PortLock`/`RingLock`) with **0** nested acquires and no allocation/name-query/IPC/wait calls held under lock; **3** `POOL_FLAG_NON_PAGED` `ExAllocatePool2` sites paired 1:1 with **3** `ExFreePoolWithTag` sites; **4** `FltGetFileNameInformation` sites all released via `FltReleaseFileNameInformation`. Removed the duplicate `SentinelPostWrite` forward declaration and added `Stopping != 0` teardown guards to `SentinelProcessCreateNotify`, `SentinelLoadImageNotify`, `SentinelObPreProcessCallback`, and `Stopping != 0` + `KeGetCurrentIrql() > APC_LEVEL` guards to `SentinelRegistryCallback`. Enforced via static checks in `tests/windows/test_minifilter_source_contract.py` (10/10).
- [x] Added native fault-injection coverage in `native/sentinel_minifilter/tests/test_minifilter_contract.c` (`test_disconnect_kill_switch_and_cold_cache_fault_injection`: disconnect across all 3 surfaces, cold/expired verdict cache, kill-switch precedence, ring overflow, NULL guards) and transport disconnect/partial-EOF/timeout/reconnect tests in `tests/windows/test_transport_and_normalizer.py` (5/5). Telemetry-only default and fail-open behavior are preserved.
- [x] Expanded `ScanCache` concurrency and recovery tests in `tests/engine/test_workstream_e_cache_and_perf.py` (8/8 passed in 13.29s): 6-reader / 3-writer / 1-invalidator concurrency run completed with zero lock or corruption errors and measured lookup latency **`p50=1.194ms`, `p95=8.719ms`, `p99=14.120ms`** (`n=480`); nested `begin_batch()`/`end_batch()` corruption recovery, `archive_member_cache` HMAC tamper rejection and TTL expiry, and concurrent corruption recovery + `close()` under active worker load all passed without altering SQLite connection ownership.
- [x] Local Linux verification passed (Python 3.11.2, `QT_QPA_PLATFORM=offscreen`): JSON/schema/WDK XML validation, `compileall`, `scripts/validate_definitions.py --check-docs --strict-lint` (60,000 hashes, 515 YARA rules, 433 indicators, 0 duplicate hashes), `scripts/generate_sbom.py`, all 3 native C contract binaries under `gcc -std=c11 -Wall -Wextra -Werror -pedantic` (`sentinel_minifilter`, `sentinel_wfp`, `sentinel_service`), `tests/scanning/` (44/44), `tests/security/` (37/37), `tests/engine/test_workstream_e_cache_and_perf.py` (8/8), and `tests/windows/` contract suites (`test_minifilter_source_contract.py` 10/10, `test_protocol_and_policy.py` 9/9, `test_transport_and_normalizer.py` 5/5).
- [ ] Run unavailable CI matrix checks on GitHub Actions / Windows runners: `ruff`, `bandit`, `cmake`/`ctest`, `clang`, Python 3.12 matrix jobs, WDK `.sys` builds & test-signing (`sentinel_minifilter.sys`, `sentinel_wfp.sys`), and Nuitka/Inno Setup package-smoke builds. (Not run locally: `ruff`, `bandit`, `cmake`, `ctest`, `clang`, and Windows WDK toolchains are absent in this environment; combined full-process pytest also exceeded the remote command deadline while running `tests/windows/` after `tests/security/`.)
- [ ] Keep Driver Verifier, low-resource simulation, install/uninstall loops, Defender/EDR coexistence/soak tests, and WHQL/EV signing as explicit Windows VM release gates; host CI does not substitute for them.

**Safety rule:** Phase 2 does not enable file-open enforcement, change the default telemetry-only mode, or claim production kernel readiness. Unsupported or incomplete inspection must never be represented or cached as clean.


---

## 20. Phase 3 Implementation — Controlled Prevention Readiness & Production Hardening

**Phase objective:** Move Sentinel from Phase 2 stability work toward a narrowly scoped, independently validated prevention capability on Windows, while completing production-readiness work across the user-mode engine, service, updater, and release process.

**Phase 3 is not blanket kernel enforcement.** The default remains telemetry-only. No prevention capability becomes default-on merely because its code or contract tests exist. Each enforcement surface must pass its own design, failure-mode, Windows VM, false-positive, performance, rollback, and release-evidence gates.

### 20.1 Entry criteria and dependencies

- [ ] Confirm the final Phase 2 head is merged and record its exact commit SHA.
- [ ] Confirm the complete GitHub Actions matrix is green on the merged commit: Linux and Windows, all supported Python versions, lint/security, native contract tests, and WDK build/package jobs.
- [ ] Resolve all CI failures and flaky tests; retain links to the final successful run and artifacts.
- [ ] Reconcile the merged source against the Phase 2 ledger. Re-run focused archive, cache, native transport, minifilter lifecycle, and service tests against the actual release candidate.
- [ ] Keep Windows VM-only gates explicit: Driver Verifier, low-resource simulation, repeated load/unload and install/uninstall, reboot/recovery, Defender/EDR coexistence, and sustained workload soak.
- [ ] Establish a reproducible baseline for scan latency, event-to-decision latency, CPU, memory, I/O, event loss, service recovery, and false-positive rate on supported Windows configurations.

**Entry gate:** if the full CI matrix or critical Phase 2 regression suites are not green, Phase 3 work may proceed only in isolated non-enforcement branches; do not enable or advertise prevention.

### 20.2 P0 — Production readiness and operational safety

- [x] **Capability truth and health model** *(local code & tests complete; live Windows native telemetry awaits VM runners)*
  - Define a single machine-readable capability state for each platform feature: unavailable, built, installed, enabled, running, degraded, failed, and independently validated. *(Added `operational_state` alongside `lifecycle_state` in `sentinel/engine/integrations/capability_registry.py`.)*
  - Expose driver/service version, protocol version, policy revision, last heartbeat, last successful event, queue pressure, dropped-event count, and last failure reason. *(Added to `UnifiedProtectionStatus` in `sentinel/engine/integrations/protection_health.py` and `CapabilityReport.telemetry["operational_health"]`.)*
  - Ensure UI, CLI, and service report the same authoritative state; never infer active protection from configuration alone. *(Verified across engine, CLI, REST, and `StatusPage` by `tests/windows/test_phase3_readiness_contracts.py` 6/6 and `tests/windows/test_protection_health_phase1.py` 4/4.)*
- [x] **Policy lifecycle and authorization** *(non-enforcement user-mode lifecycle complete; kernel policy push awaits Windows VM validation)*
  - Define a versioned, schema-validated policy document with explicit capability scope, policy revision, expiry, minimum driver/service versions, and rollback metadata. *(`PolicyDocument` in `sentinel/engine/integrations/policy_lifecycle.py`.)*
  - Authenticate policy provenance and reject unsigned, stale, malformed, replayed, incompatible, or downgraded policy. *(Ed25519 verification, expiry/skew, revoked key, protocol/driver/service version, scope, and anti-rollback checks verified in `test_policy_lifecycle_signing_rejection_atomic_activation_rollback_and_kill_switch`.)*
  - Separate observe, alert, and enforce actions. A policy update must be staged, validated, atomically activated, auditable, and reversible. *(`PolicyActionMode` + `stage()` / `activate_staged()` / `rollback()` / hash-chained audit trail verified.)*
  - Keep policy evaluation and threat intelligence in user mode; kernel code consumes only bounded, pre-authorized decisions. *(Default remains `observe` / `telemetry_only`.)*
- [x] **Fail-safe behavior** *(matrix and Python/C contracts verified locally; Windows VM fault injection remains pending)*
  - Document and test the result for service disconnect, stale policy, cache miss, cache expiry, timeout, queue overflow, memory pressure, driver restart, malformed messages, and shutdown. *(`FAIL_SAFE_BEHAVIOR_MATRIX` covering all 10 scenarios in `policy_lifecycle.py`, verified by `test_fail_safe_and_platform_matrices_complete_and_honest`.)*
  - Bound every callback wait and allocation. Never wait indefinitely or invoke complex parsing, filesystem traversal, network access, Python, or YARA in kernel context. *(All matrix rows enforce `0 <= max_wait_ms <= 250`; minifilter source contract verified.)*
  - Make fail-open/fail-closed behavior operation-specific and consistent with the documented Windows callback contract; do not apply one blanket rule to every callback. *(Aligned `filesystem_policy.py` `IMAGE_EXEC` callback metadata to `PsSetLoadImageNotifyRoutine` / `SentinelLoadImageNotify`, matching `minifilter.c`.)*
- [x] **Audit and recovery** *(user-mode journal/recovery complete; kernel/service uninstall recovery remains a Windows VM gate)*
  - Persist tamper-evident decision records with event identity, file/process identity, policy revision, action, reason, timing, and result. *(Hash-chained `ResponseAuditLog` + `PolicyLifecycleManager` audit chain verified.)*
  - Ensure audit backpressure cannot deadlock or indefinitely stall callbacks. Report dropped or delayed records as a health fault. *(Added `record_best_effort()` and `health(verify_chain=...)` to `sentinel/engine/response/audit.py`; verified by `test_audit_backpressure_and_hash_chain_tamper_detection`.)*
  - Provide an independently operable emergency disable, signed rollback, safe-mode startup, driver/service recovery, and clean uninstall path. *(Emergency disable and rollback implemented/tested in `PolicyLifecycleManager`; driver/service uninstall & clean recovery remain Windows VM gates in §20.6/§20.8.)*
- [ ] **Service and updater hardening**
  - Test service restart, crash loops, stale IPC handles, protocol mismatch, interrupted updates, anti-rollback, and last-known-good restoration. *(Interrupted update cleanup, anti-rollback, key rotation/revocation, and LKG restore verified locally; Windows SCM crash-loop/pipe-restart tests remain pending on Windows runners.)*
  - Verify least-privilege service accounts, IPC ACLs, executable and configuration ACLs, and update package signature verification.
  - Ensure upgrade and downgrade behavior is explicit and cannot leave a mismatched driver/service/policy combination.

### 20.3 P1 — Windows minifilter prevention pilot (opt-in only)

**Goal:** Implement and validate one narrowly scoped file-system prevention path before expanding to additional operations.

- [ ] Re-audit supported pre-operation callbacks, IRQL requirements, callback data lifetime, name-query safety, reparse-point behavior, stream/file identity, paging I/O, network volumes, and teardown/rundown synchronization.
- [ ] Select one initial policy scope with a clear threat model and narrow blast radius. Do not block arbitrary unknown files or use basename-only, PID-only, or path-string-only identity.
- [ ] Bind each decision to kernel-observed file identity and stable process generation where available; revalidate identity in user mode before authorizing a response.
- [ ] Define a versioned request/response contract with correlation IDs, deadlines, policy epoch, bounded message sizes, and explicit allow/audit/deny outcomes.
- [ ] Implement a bounded decision cache keyed by stable identity plus policy/definition epoch. Cache only decisions whose provenance and expiry are valid; invalidate on policy, definition, identity, or trust changes.
- [ ] Add race tests for rename, replace, delete/recreate, hard links, reparse points, alternate data streams, concurrent writes, and file mutation between event and response.
- [ ] Add deterministic fault injection for service loss, timeout, stale cache, cache collision, allocation failure, queue saturation, malformed reply, cancellation, and unload during active callbacks.
- [ ] Keep the initial feature behind an explicit opt-in setting and a signed policy capability. Ship audit-only first; collect would-block telemetry and review false positives before allowing deny decisions.
- [ ] Measure event-to-decision latency and workload impact under cold/warm cache, high I/O, large files, network shares, and concurrent scans.
- [ ] Validate on supported Windows VMs with Driver Verifier, stress, reboot, upgrade, rollback, uninstall, and coexistence testing.

**Pilot exit criteria:** no unresolved critical/high driver defect; all failure modes bounded and tested; no callback deadlocks or resource leaks; independent VM validation complete; false-positive corpus and opt-in field evidence reviewed; emergency disable and rollback demonstrated. Passing this gate authorizes only a limited opt-in pilot, not default-on protection.

### 20.4 P1 — Windows registry and process protection readiness

- [x] Inventory registry callback coverage, notification classes, IRQL constraints, transaction semantics, altitude requirements, and operation-specific failure behavior. *(Extended `RegistryOperationContract` in `sentinel/engine/integrations/registry_policy.py` with `irql_limit`, `transaction_semantics`, `failure_behavior`, and `altitude_requirement`.)*
- [x] Define a narrow registry protection threat model and explicit protected key/value scope; avoid broad system-wide blocking. *(Defined `REGISTRY_PROTECTION_SCOPE` and `get_registry_threat_model()` in `sentinel/engine/integrations/registry_policy.py` with `default_mode="audit_only"`, `kernel_enforcement_enabled=False`, and `broad_system_wide_blocking_permitted=False`; verified in `tests/engine/test_phase3_continuation.py`.)*
- [x] Ensure registry decisions are based on canonicalized object identity and operation metadata, not fragile string-prefix checks. *(Added `normalize_registry_key_path()` handling slashes, redundant separators, relative `..` segments, trailing backslashes, and null bytes; used by both `normalize_registry_hive()` and `RegistryRule.matches()`.)*
- [ ] Add tests for create, set, delete, rename, symbolic links, transactions, callbacks during shutdown, malformed data, and policy changes. *(Create/set/delete/rename & canonicalization verified in `test_registry_canonicalization_contracts_and_operations`; live Windows symbolic-link/transaction/shutdown callback tests remain Windows VM gates.)*
- [x] Validate process-create and image-load telemetry identity using PID plus creation time and kernel-observed image metadata; handle PID reuse and process exit races. *(User-mode `ProcessGraph` generation keying, PID reuse retirement, stale exit rejection, out-of-order/mismatched event rejection, parent generation binding, and `PROTECTED_INACCESSIBLE` fallback verified in `tests/engine/test_phase3_continuation.py`; live Windows `PsSet*` validation awaits Windows VM runners.)*
- [ ] Keep registry and process enforcement disabled until each has its own independent validation and rollback gate. Do not bundle them into the file-system pilot.

### 20.5 P1 — User-mode detection and response production hardening

- [x] Finish the detector/plugin inventory: stable IDs and versions, trust tiers, resource budgets, cancellation, isolation boundaries, health reporting, and unsupported/incomplete semantics. *(Added `get_detector_inventory()` on `SentinelEngine` and `ScanOrchestrator`; verified in `test_detector_inventory_metadata_and_budgets`.)*
- [x] Verify all scan entry points share the same authoritative orchestrator, verdict policy, DefinitionStore, cache contract, and quarantine service. *(Verified CLI, service, core scanner, and real-time wrapper delegate to `SentinelEngine` / `VerdictPolicy` / `ScanCache` in `test_all_scan_entry_points_share_authoritative_engine_components`.)*
- [x] Complete archive parser adversarial fuzzing and regression corpora for malformed headers, truncation, integer overflow, decompression bombs, encryption, unsupported methods, nested archives, and resource exhaustion. *(Added `tests/scanning/test_archive_adversarial_fuzz.py` with adversarial corpus + 60 seeded header-mutation fuzz iterations; fixed a real unhandled `zlib.error` crash in `sentinel/engine/scanning/archive/tar_plugin.py`. Full `tests/scanning/` passes 46/46.)*
- [x] Add structured error taxonomy and preserve partial results without converting parser errors, cancellation, or timeouts into clean verdicts. *(Added `PolicyLifecycleError`, `STRUCTURED_ERROR_CODES`, and `classify_error_code()` in `sentinel/engine/errors.py`; incomplete archive results verified never to return or cache `FileOutcome.CLEAN`.)*
- [ ] Verify quarantine restore eligibility, rollback, audit integrity, key-loss behavior, and interrupted-operation recovery on Windows and Linux. *(Linux verified via `tests/response/` 14/14 and `test_quarantine_key_loss_and_unverified_restore_fail_closed`; Windows execution awaits Windows CI/VM.)*
- [x] Verify definition update atomicity under concurrent scans, signature rotation/revocation, anti-rollback, interrupted activation, and cache invalidation. *(Verified in `tests/intelligence/test_phase3_update_atomicity_and_recovery.py` 4/4: concurrent scans during live Ed25519 update, key rotation & revocation, anti-rollback, cache invalidation, interrupted staging cleanup, and LKG restore.)*
- [x] Exercise real-time event loss/reconciliation and service restart recovery under sustained filesystem churn. *(Verified burst queue overflow accounting at `queue_maxsize=8`, persistent recovery DB replay across restart, and `reconcile_startup()` completion in `test_realtime_burst_churn_overflow_and_restart_recovery`.)*
- [x] Add ransomware-like behavior monitoring only with a documented behavior model, benign application corpus, bounded event collection, explainable evidence, and non-destructive default response. *(Verified benign-vs-malicious corpus, canary tripwire, extension rename burst, MITRE T1486 metadata, and non-destructive behavior in `test_ransomware_behavior_model_benign_vs_malicious_non_destructive` and `tests/behavioral/` 4/4.)*

### 20.6 P2 — Release engineering, compatibility and maintainability

- [x] Publish a supported OS/build matrix and explicitly separate tested, supported, experimental, and unavailable capabilities. *(Added `SUPPORTED_PLATFORM_MATRIX` and `get_supported_platform_matrix()` in `sentinel/engine/integrations/policy_lifecycle.py` and embedded in diagnostics exports.)*
- [ ] Produce reproducible signed release artifacts, SBOM, dependency/license inventory, provenance attestations where available, and checksums. *(CycloneDX 1.5 SBOM with 16 components and deterministic SHA-256 checksum manifest verified locally via `scripts/generate_sbom.py --checksums`; signed release artifacts and provenance attestations require release signing keys and CI.)*
- [ ] Validate clean install, upgrade, repair, rollback, uninstall, reboot, and offline recovery on clean Windows VMs.
- [ ] Add package smoke tests for service registration, driver installation state, ACLs, firewall/network behavior if applicable, and complete removal.
- [x] Establish performance budgets and regression thresholds for scan throughput, memory, CPU, I/O, boot impact, event latency, and service recovery. *(User-mode engine benchmark budgets enforced via `scripts/benchmark_engine.py --check-budgets`; verified passing on 22 files: cold `1.6007s` / `13.74 files/s` / `4449.9 KB` peak, warm `0.0897s` / `245.26 files/s` / `4307.4 KB` peak, `22/22` cached, `0` incomplete. Windows boot impact and kernel event latency baselines await Windows VM runners.)*
- [x] Add diagnostics export with privacy review, redaction, bounded retention, and no secrets or private file contents by default. *(Expanded secret-key redaction in `sentinel/engine/diagnostics.py`, added `max_bundle_bytes` deterministic truncation, embedded fail-safe & platform matrices, enforced `0o600` POSIX permissions, verified by `test_diagnostics_redaction_matrices_and_bounded_export`.)*
- [x] Document threat model, data flows, permissions, known limitations, incident recovery, and safe troubleshooting. *(Updated `docs/kernel/THREAT_MODEL.md` alongside `docs/kernel/RECOVERY.md` covering data flows, privacy boundaries, least-privilege permissions, platform limitations, and safe troubleshooting.)*
- [x] Keep Linux/macOS capabilities accurately scoped; do not imply Windows kernel parity on other platforms. *(Enforced in `SUPPORTED_PLATFORM_MATRIX`, `CapabilityRegistry`, and `test_fail_safe_and_platform_matrices_complete_and_honest`.)*

### 20.7 Phase 3 rollout sequence

1. Close and record Phase 2 CI and source-reconciliation evidence.
2. Establish capability health, policy lifecycle, audit, rollback, and service recovery contracts.
3. Complete minifilter pre-operation and identity/race audits.
4. Implement the single-scope file-system prevention pilot behind opt-in signed policy.
5. Run audit-only VM soak and review would-block telemetry and false positives.
6. Run opt-in enforcement VM tests with fault injection, Driver Verifier, coexistence, rollback, and uninstall.
7. Complete user-mode updater, quarantine, DefinitionStore, archive fuzzing, and real-time recovery gates.
8. Validate registry and process protection as separate workstreams; do not enable them as a side effect of the file-system pilot.
9. Publish release evidence and limitations; only then consider a broader staged rollout.

### 20.8 Phase 3 completion and release gates

- [ ] Full Linux/Windows CI matrix green on the release candidate.
- [ ] No unresolved critical/high security or correctness defects.
- [ ] Capability health and policy state are consistent across engine, service, CLI, and UI.
- [ ] Signed policy activation, rollback, emergency disable, and recovery are demonstrated.
- [ ] File-system opt-in pilot passes independent Windows VM validation and documented performance/false-positive thresholds.
- [ ] Driver Verifier, low-resource, stress, reboot, upgrade, uninstall, and coexistence evidence is retained.
- [ ] Archive fuzzing, quarantine recovery, update atomicity, and real-time reconciliation gates pass.
- [ ] Release artifacts, SBOM, supported-platform matrix, threat model, and known limitations are published.

**Phase 3 safety rule:** Phase 3 does not authorize default-on kernel enforcement, boot protection, registry blocking, process blocking, or network blocking. Each capability remains disabled or audit-only until its own independent validation gate is approved. Preserve telemetry-only as the default throughout the file-system pilot. Never claim production readiness from compilation, static checks, contract tests, or CI alone; retain Windows VM and release evidence.

