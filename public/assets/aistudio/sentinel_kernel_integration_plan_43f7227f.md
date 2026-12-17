# Sentinel Security Suite --- Deep / Kernel-Level Integration Plan

**Target:** Windows 10/11 x64 first\
**Existing stack:** Python 3.11+, PyQt6, standalone Sentinel Engine\
**Proposed native components:** Windows Service (C/C++) and Windows File
System Minifilter (WDK/C)

> Proposed roadmap only. This document does not claim that kernel
> integration is already implemented.

## 1. Executive summary

Evolve Sentinel from a user-mode antivirus into a Windows
endpoint-security application by adding carefully scoped kernel
integration. The recommended first kernel component is a **Windows File
System Minifilter** using Microsoft's documented Filter Manager
framework. A native **Sentinel Windows Service** brokers driver events
and policy messages. The existing Python Sentinel Engine remains
responsible for expensive content analysis, hashes, YARA, static
analysis, verdicts, definitions, and quarantine.

Keep the driver small. Do not put Python, YARA, archive parsing, network
access, update logic, or complex malware analysis in kernel mode. The
driver must never wait indefinitely for Python or the PyQt6 UI. Kernel
bugs can cause crashes, boot failures, data loss, or vulnerabilities;
development must use isolated VMs, test signing, Driver Verifier, crash
analysis, and staged release gates.

## 2. Goals

1.  Observe selected Windows file-system activity with low and
    measurable overhead.
2.  Connect the driver to a privileged user-mode service through a
    documented, validated protocol.
3.  Reuse the existing Sentinel Engine for detection and verdict
    calculation.
4.  Introduce narrow policy enforcement only after telemetry and failure
    handling are proven safe.
5.  Preserve system stability, user control, recoverability, and
    privacy.
6.  Provide signed installation, upgrade, rollback, and clean uninstall.
7.  Keep the PyQt6 UI independent from driver lifecycle.

## 3. Non-goals

The first release will not build a custom kernel, filesystem,
bootloader, or hypervisor; hide system objects; disable or bypass
built-in Windows protection, Secure Boot, HVCI, or code integrity; inject into processes;
use undocumented kernel APIs; run Python or complex parsers in kernel
mode; block arbitrary I/O while waiting indefinitely for user-mode
scanning; or include ELAM/WFP callouts in the first minifilter release.
Unknown files and executable extensions must not be treated as malicious
by themselves.

## 4. Target architecture

``` text
PyQt6 Desktop UI
      | authenticated local IPC
      v
Sentinel Windows Service (native C/C++)
      | Filter Manager communication port
      v
Sentinel File System Minifilter (WDK / C)
      | Windows I/O stack
      v
Windows filesystems

Windows Service <---- validated local IPC ----> Python Sentinel Engine
                                                SHA-256 / YARA / static analysis
                                                verdicts / definitions / quarantine
```

  -----------------------------------------------------------------------
  Component                           Responsibility
  ----------------------------------- -----------------------------------
  Minifilter                          Observe selected operations,
                                      collect bounded metadata, apply
                                      only a small cached policy

  Native service                      Driver connection, bounded queues,
                                      policy snapshots, authorization,
                                      audit, health and recovery

  Python engine                       Content analysis, evidence,
                                      verdicts, definitions, scan cache
                                      and quarantine

  PyQt6 UI                            Display status, alerts, scan
                                      history, policies and user choices

  Installer/updater                   Install signed components, validate
                                      versions, recover or roll back
  -----------------------------------------------------------------------

**Core rule:** the kernel observes and enforces a small policy; user
mode performs expensive analysis.

## 5. Windows technology choices

### 5.1 File System Minifilter

Use the documented Windows Filter Manager framework and WDK. Research
pre/post-operation callback responsibilities, callback registration
scope, Filter Manager communication ports, instance attachment, volume
exclusions, detach/unload, context lifetime, reference counting, IRQL
restrictions, cancellation and service-disconnection behavior. Document
Microsoft's altitude requirements for public distribution. Do not invent
a production altitude; follow Microsoft's registration process.

### 5.2 Native Windows Service

Implement a native service that starts/stops through the Service Control
Manager, authenticates its Filter Manager channel, maintains bounded
queues, validates driver/UI messages, publishes versioned policy
snapshots, recovers after service or engine restarts, reports health
separately, and records overflow, timeout, disconnect and recovery
events. Protect local IPC with Windows security descriptors and restrict
authorized identities.

### 5.3 Optional later integrations

-   **AMSI:** evaluate supported user-mode script/content inspection.
-   **Windows Filtering Platform (WFP):** separate network-protection
    project after file protection is stable.
-   **ETW:** supplemental telemetry, not a substitute for enforcement.
-   **ELAM:** defer due to specialized boot, signing, certification and
    compatibility requirements.

## 6. Security boundaries and threat model

**Assets:** system availability; user data; driver/service integrity;
definition authenticity; quarantine and keys; IPC messages; scan
evidence; privacy.

**Threats:** malformed filesystem input; malformed/replayed IPC;
unauthorized local clients; service/engine crashes; queue exhaustion;
TOCTOU file replacement; reparse points, hard links and alternate data
streams; update compromise; vulnerable-driver abuse; compatibility
conflicts.

**Mandatory controls** 1. Use documented Windows APIs and supported WDK
interfaces. 2. Validate every message length, offset, version, enum,
identifier and state transition. 3. Never treat a path string as stable
file identity; revalidate before response actions. 4. Use least
privilege and restrictive ACLs for service, device and IPC endpoints. 5.
Keep IOCTL surface minimal; prefer Filter Manager communication ports.
6. Never expose generic kernel memory read/write or arbitrary privileged
operations. 7. Authorize policy changes in the service, not just in the
UI. 8. Sign release drivers/installers; keep signing keys out of source
control. 9. Audit policy and definition versions. 10. Provide tested
recovery and uninstall procedures.

## 7. Phased implementation roadmap

Durations are planning ranges for an experienced Windows driver
developer. They exclude certification and external approval delays.

### Phase 0 --- Requirements and isolated environment (1--2 weeks)

-   Freeze a baseline of the existing engine and GUI.
-   Define supported Windows builds and architectures.
-   Choose the first file operations to observe and confirm
    telemetry-only initial operation.
-   Create a dedicated Windows development VM with snapshots.
-   Install Visual Studio, Windows SDK, WDK, WinDbg and Driver Verifier.
-   Document threat model, coding standard and boot-failure recovery.

**Deliverables:** `docs/kernel/THREAT_MODEL.md`,
`DRIVER_REQUIREMENTS.md`, `DEVELOPMENT_ENVIRONMENT.md`.

**Exit gate:** reproducible VM and recovery procedure; no driver
development on the primary workstation.

### Phase 1 --- Native service and IPC prototype (2--3 weeks)

-   Create native Windows Service project.
-   Define versioned, fixed-schema messages and bounded payloads.
-   Add authentication, authorization, timeouts and request IDs.
-   Add structured logs, health reporting and clean shutdown.
-   Build a mock driver event source and Python adapter.

**Deliverables:** `native/sentinel_service/`,
`sentinel/engine/integrations/windows_service.py`, protocol
specification and tests.

**Exit gate:** service restarts cleanly, rejects invalid/oversized
messages, and works without a driver or GUI.

### Phase 2 --- Telemetry-only minifilter prototype (3--5 weeks)

-   Create WDK minifilter project in native C.
-   Register only necessary callbacks.
-   Collect minimal metadata; do no expensive work in callback context.
-   Send events over a Filter Manager communication port.
-   Add bounded buffering and explicit queue-overflow counters.
-   Handle volume attach/detach, service disconnect and unload.
-   Test create, write, rename, delete, service restart and volume
    removal.
-   Keep this phase observe-only: do not deny or block operations.

**Deliverables:** `native/sentinel_minifilter/`, event schema, lifecycle
docs and telemetry tests.

**Exit gate:** telemetry does not change file access outcomes;
unload/restart is reliable; no unbounded allocation, wait or queue.

### Phase 3 --- Engine integration and event correlation (2--4 weeks)

-   Convert validated native events into engine requests.
-   Deduplicate repeated events and correlate related operations.
-   Revalidate file identity, size, timestamps and hash before action.
-   Use bounded queues and worker pools.
-   Invalidate cache when file content or definition/policy version
    changes.
-   Track clean, suspicious, malicious, skipped, inaccessible, error,
    timeout and cancelled separately.
-   Expose overload and engine-unavailable state.
-   Ensure file replacement after scan triggers re-evaluation.

**Deliverables:** `sentinel/engine/integrations/windows_events.py`,
correlation tests and health reporting.

**Exit gate:** events trigger headless scans; drops are measurable;
changed or inaccessible files are never silently reported clean.

### Phase 4 --- Policy and controlled enforcement (3--6 weeks)

Begin only after telemetry and engine integration are stable.

-   Define a small, versioned policy format.
-   Separate detection evidence from policy decisions.
-   Define allow, audit, request-analysis and narrowly scoped deny
    outcomes.
-   Use cached, short-lived decisions where appropriate.
-   Define strict decision deadlines and explicit timeout behavior.
-   Protect against stale decisions and file replacement races.
-   Add audit-only mode, policy preview and safe-disable/recovery
    controls.
-   Test with benign fixtures and EICAR before wider enforcement.
-   Authenticate policy distribution.

**Critical rule:** never synchronously wait for Python or the GUI from a
kernel callback. Never make an unbounded user-mode round trip. If no
safe decision arrives by the documented deadline, follow a pre-approved
failure policy and log it.

**Exit gate:** decisions are bounded, deterministic and auditable;
service-crash and timeout behavior is tested; broad denial is not
enabled by default.

### Phase 5 --- Driver hardening (3--6 weeks)

-   Review memory ownership, synchronization, lifetimes and callback
    teardown.
-   Audit every communication path.
-   Run Driver Verifier in isolated VMs.
-   Use WinDbg for crash and deadlock analysis.
-   Fuzz message parsing and policy validation in a safe harness.
-   Stress high-volume file I/O, large files, rapid rename/delete and
    volume removal.
-   Test sleep/resume, shutdown and service restart.
-   Test interaction with built-in Windows protection, backup, encryption, sync and
    endpoint tools.
-   Measure CPU, memory, I/O latency, event loss and queue depth.
-   Review HVCI/Memory Integrity and Secure Boot compatibility.

**Exit gate:** no unresolved critical/high-severity driver defects; no
reproducible crash/deadlock in supported test matrix; recovery and
uninstall proven.

### Phase 6 --- Installer, signing and lifecycle (2--4 weeks plus external approval)

-   Package service, driver, engine, definitions and UI with explicit
    version compatibility.
-   Follow current Microsoft driver signing and distribution
    requirements.
-   Use test signing only in isolated development environments.
-   Never ask end users to disable Secure Boot or platform security.
-   Implement upgrade sequencing, rollback, recovery and clean
    uninstall.
-   Ensure failed upgrades cannot leave a partially installed component.
-   Add privacy-conscious diagnostics.

**Exit gate:** clean installation, upgrade, rollback and uninstall leave
the system consistent; release provenance is verifiable.

### Phase 7 --- Beta and production readiness (4--8 weeks minimum)

-   Start with opt-in telemetry-only beta.
-   Collect crash, performance, queue and false-positive data with
    consent.
-   Test clean Windows installs and realistic workloads.
-   Run limited controlled enforcement beta only after review.
-   Publish security, privacy, compatibility and recovery documentation.
-   Obtain independent driver security review.

**Exit gate:** no unresolved critical defects; performance and
false-positive targets met; support and recovery operational.

## 8. Proposed repository layout

``` text
simple_antivirus/
├── sentinel/
│   ├── engine/integrations/
│   │   ├── windows_service.py
│   │   └── windows_events.py
│   ├── core/
│   └── ui/
├── native/
│   ├── sentinel_service/
│   │   ├── src/
│   │   ├── include/
│   │   └── tests/
│   └── sentinel_minifilter/
│       ├── src/
│       ├── include/
│       ├── tests/
│       └── package/
├── protocol/
│   ├── driver_messages.schema.json
│   └── policy.schema.json
├── docs/kernel/
│   ├── THREAT_MODEL.md
│   ├── DRIVER_REQUIREMENTS.md
│   ├── IPC_PROTOCOL.md
│   ├── TESTING.md
│   ├── INSTALLATION.md
│   └── RECOVERY.md
└── tests/
    ├── integration/
    └── windows/
```

Do not commit compiled `.sys`, `.cat`, `.inf`, `.exe`, signing keys or
private certificates without a deliberate artifact and signing policy.

## 9. Driver-to-service protocol

Every message should include protocol version, message type, bounded
payload length, request/event identifier, correlation identifier,
timestamp with defined clock semantics, file identity metadata where
available, and explicit flags/status codes.

Reject unknown versions, invalid lengths, unexpected types and malformed
payloads. Avoid sending file contents through the driver channel. User
mode should access content through normal permission-checked file APIs
and revalidate identity before response.

## 10. Performance and reliability targets

Set measurable targets before enabling enforcement.

  Metric              Requirement
  ------------------- --------------------------------------------
  Callback work       Minimal and bounded
  Driver queue        Bounded memory; explicit overflow counters
  Wait on Python/UI   None; never indefinite
  Event loss          Never silent; drops counted and visible
  File outcomes       Every item has explicit status
  File identity       Revalidated before response
  Crash recovery      Documented and VM-tested
  Overhead            Benchmarked against clean baseline

Do not advertise zero overhead. Publish test conditions and measured
results.

## 11. Test strategy

**Unit:** protocol validation, policy schema, version compatibility,
deduplication, file identity revalidation, service state machine,
timeout and overflow accounting.

**Driver:** load/unload, attach/detach, service disconnect, malformed
messages, high-volume file I/O, volume removal, sleep/resume, shutdown,
Driver Verifier and crash analysis.

**Security:** unauthorized IPC, invalid/replayed policy messages, queue
exhaustion, file replacement between scan and response, reparse points,
alternate data streams, service crash, corrupt/rolled-back definitions,
installer tampering.

Use benign fixtures and EICAR for pipeline validation. Do not run live
malware on a developer workstation. Any malware research belongs in an
isolated, authorized lab with snapshots and no production data.

## 12. CI/CD

Create separate lanes: 1. Python: pytest, Ruff, Bandit, coverage and
packaging. 2. Native service: compiler warnings, static analysis, unit
and protocol tests. 3. Driver: WDK build, static analysis and package
validation on controlled Windows runners. 4. Integration: isolated
Windows VM install/load/telemetry/restart/unload/uninstall tests. 5.
Release: signed artifacts, provenance, checksums, version compatibility
and approval.

Keep production signing keys out of source code. Restrict signing
permissions and audit releases.

## 13. Other platforms

Do not make the Windows driver cross-platform. For Linux, assess a
separate user-mode fanotify integration first; evaluate eBPF only for
narrowly scoped telemetry after compatibility and verifier constraints
are understood. macOS requires a separate assessment of Endpoint
Security and Apple's entitlement/signing requirements. Keep a common
engine API with platform-specific adapters.

## 14. Risks and mitigations

  -----------------------------------------------------------------------
  Risk                    Impact                  Mitigation
  ----------------------- ----------------------- -----------------------
  Driver bug              BSOD, boot/filesystem   Minimal scope, VM
                          instability             testing, Driver
                                                  Verifier, staged
                                                  release

  Synchronous user-mode   Deadlock or I/O stall   Bounded asynchronous
  dependency                                      architecture

  False positives         User data unavailable   Audit-only rollout,
                                                  evidence thresholds,
                                                  recovery

  Stale verdict           Incorrect allow/deny    Revalidate identity and
                                                  content

  Queue exhaustion        Missed events/resource  Bounded queues,
                          exhaustion              backpressure, visible
                                                  counters

  Signing failure         Driver cannot load      Plan Microsoft signing
                                                  early

  Product conflict        Stability/performance   Compatibility matrix
                          issues                  

  Key compromise          Quarantine exposure     OS-backed key
                                                  protection

  Update compromise       Malicious               Signed manifests, key
                          definitions/policy      rotation, rollback
                                                  protection
  -----------------------------------------------------------------------

## 15. First implementation sprint --- K0

Do not begin by writing a driver that blocks file operations. Build the
service and protocol first.

-   [ ] Create `native/sentinel_service/` native Windows Service
    project.
-   [ ] Create `protocol/driver_messages.schema.json`.
-   [ ] Define protocol versioning, message limits and error codes.
-   [ ] Implement mock event producer.
-   [ ] Implement service-side validation and bounded event queue.
-   [ ] Add Python adapter forwarding mock events to `SentinelEngine`.
-   [ ] Add health reporting for service, engine and future driver
    states.
-   [ ] Test malformed messages, disconnects and service restarts.
-   [ ] Document VM setup, snapshots and recovery.

**Definition of done:** service starts/stops cleanly, accepts only
authorized bounded messages, survives client disconnects, and sends mock
file events to the headless engine without PyQt6. No driver or
enforcement behavior is required for K0.

## 16. Release stages

  Stage   Capability                         Distribution
  ------- ---------------------------------- ---------------------------
  K0      Native service and mock protocol   Developer builds
  K1      Telemetry-only minifilter          Isolated test VMs
  K2      Engine-correlated events           Internal testing
  K3      Audit-only policy evaluation       Opt-in technical beta
  K4      Narrow controlled enforcement      Limited beta after review
  K5      Signed supported Windows release   After all release gates

## 17. Final recommendation

Build the Windows Service and protocol first, then a telemetry-only
minifilter. Keep complex malware analysis in the existing Python
Sentinel Engine. Introduce enforcement only after event handling,
failure behavior, file identity checks and driver lifecycle pass
rigorous testing.

A kernel driver is privileged code that can affect the entire operating
system. The safest path is a small native driver, an isolated service, a
reusable user-mode engine, strong signing and update controls, and a
slow evidence-based rollout.

**Next milestone: K0 --- native service plus mock protocol. Do not start
with blocking file operations.**
