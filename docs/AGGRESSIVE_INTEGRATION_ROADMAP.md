# Sentinel AV — Aggressive Integration Roadmap

**Status:** Proposed execution plan  
**Product target:** Sentinel AV 2.x  
**Platform priority:** Windows 10/11 x64 first; ARM64 after x64 validation  
**Strategy:** Integrate the strongest existing Sentinel capabilities into one dependable protection pipeline, address Sentinel's documented integration gaps, and validate every OS-level claim.

> Aggressive means short delivery cycles, explicit ownership, measurable gates, and removal of disconnected/stub integrations. It does not mean enabling unvalidated kernel enforcement or sacrificing endpoint stability.

## 1. Mission and comparison outcome

The comparison identified two different profiles:

- **Sentinel strengths to preserve:** resilient YARA loading and diagnostics; local threat intelligence (reported baseline: 60,000 SHA-256 entries); a substantial YARA corpus (reported baseline: 515 rules); signed definitions and richer validation/telemetry.
- **Sentinel gaps to close:** registry protection is too narrow and partly marker-driven; callback registration and failure states need stronger handling; process-aware policy is incomplete; kernel protection coverage is narrower; process-memory inspection is not yet a mature integrated capability.
- **Integration capabilities to implement independently:** broader operation-specific registry monitoring, process-aware decisions, more complete kernel event coverage, and memory-oriented YARA inspection.
- **Do not copy:** third-party source code, proprietary assets, or unlicensed rule content. Implement capabilities independently, with provenance and license review for all external intelligence.

The objective is not to win a feature-count comparison. Sentinel must demonstrate that each protection layer starts, registers, receives events, makes a policy decision, responds safely, recovers after failure, and reports truthful health.

## 2. Non-negotiable architecture

1. `sentinel/engine/` remains the authoritative, PyQt-free policy and detection layer.
2. Native Windows code collects/enforces only the OS-level operations that genuinely require it. Do not put Python, YARA, archive parsing, or complex policy evaluation in kernel mode.
3. Native events cross a versioned, authenticated, bounded IPC contract into a user-mode service. The service correlates events and asks the engine for policy.
4. Desktop UI, CLI, and REST are clients of the same engine/service contracts. No duplicate registry, process, verdict, or quarantine implementations.
5. Every capability has explicit states: **implemented**, **supported**, **registered**, **running**, **healthy**, and **validated**. These states are not interchangeable.
6. Fail closed for security-critical initialization where continuing would create a false protection claim. Optional features may degrade only with a visible health warning and documented fallback.
7. Default to audit/telemetry mode for new kernel event sources. Enforcement is enabled only after VM validation, rollback tests, and performance review.

### Target event-to-response flow

`Windows event source → native collector/filter → validated IPC → event normalizer → process/file identity resolver → policy engine → response coordinator → audit/telemetry → UI/CLI/API`

All response actions must be attributable to an event, policy revision, evidence set, and operation ID.

## 3. Execution phases

### Phase 0 — Integration inventory and capability truth (Days 1–5)

**Goal:** Establish exactly what works today before changing behavior.

- Inventory all registry, process, image-load, file-system, minifilter, service, AMSI, WFP, USB, and self-protection code.
- Trace every registration call from entry point to return value. Record required vs optional callbacks, cleanup/unregister behavior, supported OS versions, and test coverage.
- Identify hardcoded registry markers and replace the concept with a documented rule/policy model.
- Trace native events through IPC to engine policy and response. Mark dead ends, mock-only paths, duplicated state, and UI-only toggles.
- Add a machine-readable capability registry and a diagnostic command/report that explains why a capability is unavailable.
- Establish Windows VM baselines: clean boot, install, service start, driver load, scan, event delivery, stop, uninstall, reboot, and crash recovery.

**Deliverables:** capability matrix; event-flow diagrams; registration inventory; risk register; reproducible Windows test environment.

**Exit gate:** no capability is described as active unless the code path and observable runtime evidence prove it.

### Phase 1 — Registry protection rebuilt as a real subsystem (Weeks 2–3)

**Goal:** Replace narrow hardcoded registry markers with maintainable, process-aware registry policy.

- Define registry event models for create/open, set value, delete value/key, rename where supported, and security-descriptor changes where supported by the chosen observation mechanism.
- Build a versioned rule schema with operation, hive/path scope, value name/type constraints, process identity, signer/publisher context where available, action, severity, rationale, and expiry.
- Support exact paths and carefully bounded wildcard/prefix matching. Avoid broad rules that cause system instability.
- Separate rule evaluation from event collection. The collector reports facts; the engine owns policy and verdict.
- Add process-aware rules for common persistence and security-control tampering locations. Start in audit mode and use a labeled benign workload to tune false positives.
- Make callback registration atomic from the capability's perspective: required registration failure means the feature is unavailable and health is degraded/fatal according to product policy; optional registration failure is surfaced precisely.
- Implement reverse-order unregister, partial-initialization cleanup, repeated start/stop tests, and service/driver restart recovery.
- Add a registry event simulator for deterministic unit tests and isolated Windows integration tests for real events.

**Deliverables:** registry event contract; registry policy engine; rule pack with provenance; callback lifecycle tests; audit report.

**Exit gate:** operations are correctly attributed to the initiating process; rule decisions are deterministic; no silent callback-registration failure; no enforcement until false-positive and rollback gates pass.

### Phase 2 — Process identity and behavior foundation (Weeks 3–5)

**Goal:** Make every event and policy decision process-aware.

- Create a stable process identity: PID plus process creation time, image path/file identity, parent identity, user/session, and signer metadata when obtainable.
- Handle PID reuse, process exit races, inaccessible metadata, protected processes, and identity changes explicitly.
- Normalize process-create, process-exit, image-load, and supported thread/process notification events into a common schema.
- Add a process graph with bounded retention and explicit privacy limits; do not collect command lines or user data without a documented need.
- Correlate process activity with registry persistence attempts, file writes, script launches, and network telemetry where available.
- Implement policy scopes: global, process class, signer, parent-child relationship, and per-event operation.
- Add allow/deny/monitor policy precedence, rule conflict explanations, and safe defaults.
- Keep enforcement decisions in user mode unless a narrowly scoped kernel decision is essential and independently justified.

**Deliverables:** process identity service; event normalizer; bounded process graph; process-aware policy tests.

**Exit gate:** no policy relies on PID alone; race conditions and missing metadata are represented as uncertainty, not silently trusted.

### Phase 3 — Kernel integration hardening (Weeks 4–8; parallel WDK track)

**Goal:** Turn native foundations into a reliable, supportable Windows integration.

- Establish pinned WDK/SDK/compiler versions and reproducible x64 driver builds in CI.
- Audit DriverEntry, callback registration, device creation, symbolic links, ACLs, IOCTLs, unload paths, and all partial-failure cleanup.
- Build a registration table that records each callback's required/optional status, registration result, teardown function, and runtime health.
- Verify process, image-load, registry, and minifilter callback coverage individually; do not assume one callback proves another capability.
- Harden IPC: restrictive ACLs, authenticated client identity, protocol version negotiation, strict message sizes, validation, replay/sequence protection, and timeouts.
- Add watchdog and service/driver coordination that avoids restart loops and safely handles service absence.
- Run Static Driver Verifier, CodeQL where applicable, Driver Verifier, load/unload stress, suspend/resume, reboot, upgrade, uninstall, and crash-injection tests in disposable VMs.
- Measure boot impact, CPU, memory, I/O latency, event loss, and contention under realistic workloads.
- Keep new callbacks in telemetry-only mode until the validation record is complete.

**Deliverables:** reproducible driver build; callback health matrix; hardened IPC; Driver Verifier reports; VM test evidence; performance report.

**Exit gate:** zero unresolved critical driver defects; no leaks or bugchecks in defined stress runs; all required registrations verified; safe rollback and uninstall proven. No WHQL/attestation claim without the relevant Microsoft process completed.

### Phase 4 — Process-memory inspection and YARA integration (Weeks 6–9)

**Goal:** Add bounded memory inspection without destabilizing endpoints or overstating coverage.

- Design a user-mode memory acquisition service with explicit privileges, process eligibility rules, timeouts, cancellation, and per-process byte limits.
- Support safe inspection of accessible process regions; record unreadable, protected, skipped, and timed-out regions as incomplete.
- Feed bounded memory snapshots/buffers into a dedicated YARA scan interface. Do not pass arbitrary unbounded process memory to the existing file scanner.
- Add memory-specific YARA namespaces and rule metadata: source, license, target platform, confidence, required context, false-positive notes, and update timestamp.
- Separate memory detections from file detections and correlate them using process identity and evidence provenance.
- Ensure memory YARA results cannot trigger destructive response solely from weak/contextual matches.
- Add synthetic test processes and benign memory corpora; test false positives, partial reads, high memory pressure, process exit races, and cancellation.
- Make the UI clearly distinguish memory scan coverage from full-system or full-process inspection.

**Deliverables:** memory scan API; bounded YARA memory adapter; curated memory rules; coverage reporting; adversarial tests.

**Exit gate:** bounded resource use; accurate incomplete-scan reporting; no kernel memory scanning dependency; validated false-positive behavior.

### Phase 5 — Unified response, telemetry, and operator experience (Weeks 8–10)

**Goal:** Make detection and response consistent across file, registry, process, USB, and future network events.

- Route all detections through the existing verdict/evidence policy and response coordinator.
- Require event ID, process identity, object identity, detector/rule provenance, policy revision, confidence, and reason code.
- Use a staged response: observe → alert → recommend → contain/quarantine → block. Each step requires its own validation and authorization policy.
- Add deduplication, rate limits, event-loss counters, bounded queues, and durable audit records.
- Revalidate file/process identity immediately before any response to avoid TOCTOU errors.
- Make quarantine and rollback idempotent. Registry remediation must preserve original values and security descriptors where possible and provide a tested restore path.
- Show actual protection health, active registration status, event delivery, last error, and current enforcement mode in UI/CLI/API.
- Add a unified incident timeline without inventing live counters or claiming protection when collectors are offline.

**Deliverables:** unified event schema; response coordinator integration; incident timeline; audit and recovery tests.

**Exit gate:** every response is explainable and reversible where feasible; audit trail survives restart; UI state matches runtime state.

### Phase 6 — Intelligence quality and release hardening (Weeks 10–12)

**Goal:** Make Sentinel's existing intelligence advantage dependable and maintainable.

- Preserve per-rule YARA isolation, diagnostics, validation, and fallback behavior.
- Ensure one invalid YARA rule cannot disable the complete ruleset; report each rejected rule and continue safely.
- Verify hashes, rule sources, duplicates, freshness, license/redistribution terms, and provenance before release.
- Add rule regression tests against benign software, Windows components, and known test artifacts.
- Build separate, signed definition channels for stable and experimental content.
- Add rollback, revocation, anti-rollback, and last-known-good recovery tests.
- Measure scan latency, memory use, rule compilation time, and event-to-alert latency.
- Publish a reproducible test report and an explicit limitations list.

**Deliverables:** signed stable rule pack; provenance manifest; regression report; performance report; release candidate.

**Exit gate:** no unverified rule feed; no silent ruleset loss; update rollback and signature verification pass; detection quality is measured, not inferred from rule count.

## Current implementation checkpoint — 2026-12-17

**Active work:** [PR #12](https://github.com/zikani/simple_antivirus/pull/12), draft branch `feat/aggressive-native-integration-phase0`, targeting `main`.

The PR implements callback registration diagnostics and registry notification structure fixes; a v2 native wire ABI; process create, image-load, and exit forwarding; PID-plus-creation-time process identity; and file requestor attribution carried into bounded engine-side per-process file history. Regression tests and protocol documentation were added.

**Status:** implemented in the PR, not yet merged or runtime-validated. Portable native contract tests and compile/lint/security checks have passed on reported runs; the WDK x64 build passed on a preceding head. A later source-contract correction caused a new CI run, so latest-head Python and Windows jobs must be checked before calling the PR green. No claim is made that registry enforcement, behavioral detection, memory YARA, or production kernel protection is complete.

### Immediate next work — ordered integration tickets

1. **Finish PR #12 CI and review:** verify latest-head Python, native Windows, schema, and WDK jobs; reconcile C/Python structure offsets and protocol v2 rejection behavior.
2. **Windows runtime validation:** in disposable VMs, test installation, callback registration/teardown, process lifecycle ordering, PID reuse, file attribution, service disconnect/reconnect, reboot, unload, and Driver Verifier. Record reproducible evidence.
3. **Event transport hardening:** add stable event IDs, sequence numbers, strict size limits, malformed-message tests, queue backpressure, event-loss counters, deduplication, and reconnect reconciliation.
4. **Unified event normalizer:** define versioned file/process/registry event models with source, timestamp, identity confidence, and explicit unknown/incomplete metadata.
5. **Process graph and behavioral correlation:** connect parent-child relationships, image loads, file writes, and registry changes using PID plus creation timestamp; resolve signer and file identity in user mode; bound retention and protect privacy.
6. **Registry audit-mode rules:** add a versioned operation-specific rule schema, deterministic matching, provenance, expiry, and process-aware context. Begin with narrow persistence/security-tampering rules in audit mode; evaluate against benign Windows workloads.
7. **Authoritative policy integration:** feed normalized events to the engine's verdict/evidence policy; define precedence, reason codes, policy revision, and safe fallback for missing metadata or unhealthy collectors.
8. **Response coordinator:** implement observe/alert/recommend first. Add quarantine or containment only with authorization, identity revalidation, durable audit, idempotency, and tested rollback. Kernel blocking remains disabled until independently validated.
9. **Bounded memory YARA:** implement user-mode memory acquisition and a separate bounded buffer scanner with access controls, byte/time limits, cancellation, and truthful partial-coverage reporting.
10. **Capability health and operator visibility:** expose registration, collector health, event loss, correlation coverage, policy state, response mode, and validation evidence consistently in service, CLI, and UI.

**Immediate milestone exit gate:** latest-head CI results are reviewed; native runtime tests pass in disposable Windows VMs; no critical driver defect remains; v2 ABI and reconnect behavior are verified; event-to-process correlation is generation-safe. Registry rules stay audit-only until false-positive, rollback, and performance evidence supports a later enforcement decision.

## 4. Release sequence and decision gates

| Target | Required outcome | Release rule |
|---|---|---|
| 2.0.0 Integration Foundation | Capability truth, unified event model, lifecycle correctness, registry audit mode | No new kernel enforcement claims |
| 2.1.0 Registry & Process | Process-aware registry rules, process identity, auditable event correlation | Enforcement only for validated narrow policies |
| 2.2.0 Native Reliability | Reproducible WDK builds, callback health, hardened IPC, VM validation | Driver readiness published per capability |
| 2.3.0 Memory Inspection | Bounded process-memory YARA and coverage reporting | Protected/inaccessible memory never reported as scanned |
| 2.4.0 Unified Protection | Consistent response, telemetry, rollback, operator visibility | All response paths use common policy |
| 3.0.0 Commercial Readiness | Stable updates, signed releases, supportability, enterprise boundary | Legal, security, privacy, and release gates passed |

Dates are engineering targets, not promises. A phase moves only when its exit gate is supported by test evidence.

## 5. Engineering execution rules

- Work in small pull requests grouped by subsystem; avoid a single giant integration branch.
- Every PR includes tests, threat model, failure behavior, resource budget, permissions, privacy impact, rollback plan, and documentation.
- Use unit tests for policy and lifecycle, simulator tests for event normalization, and isolated Windows VMs for actual OS integration.
- Keep a known-good driver and installer rollback path. Never test experimental drivers on a primary workstation.
- Maintain separate statuses for **Not started**, **In progress**, **Implemented not validated**, **Validated**, **Blocked**, and **Deferred**.
- Never mark a bridge, stub, mock, callback declaration, or UI toggle as a working integration.
- Track event loss, false positives, false negatives, latency, resource consumption, crash rate, and recovery success as first-class metrics.
- Do not increase rule counts to create the appearance of progress. Quality, provenance, and measured coverage take precedence.

## 6. First 10 engineering tickets

1. **PR #12 validation and review:** finish latest-head CI; reconcile native/Python ABI, protocol v2 compatibility, and payload bounds.
2. **Windows VM runtime evidence:** test driver/service lifecycle, callbacks, process lifecycle, PID reuse, file attribution, recovery, and Driver Verifier.
3. **Transport reliability:** event IDs, sequence/replay handling, queue limits, event-loss counters, malformed messages, and reconnect recovery.
4. **Event normalizer:** versioned file/process/registry records with provenance, identity confidence, and incomplete-state semantics.
5. **Process graph:** parent-child and image-load relationships keyed by PID plus creation time, with bounded retention.
6. **Registry audit pipeline:** operation-specific event schema and process-aware rules for narrowly scoped persistence/security-control events.
7. **Policy engine integration:** normalized native events enter authoritative engine verdict/evidence policy with deterministic precedence and reason codes.
8. **Response coordinator:** observe/alert/recommend, then reversible and authorized quarantine/containment after identity revalidation.
9. **Memory YARA prototype:** bounded user-mode acquisition, buffer scanning, cancellation, and coverage reporting.
10. **Capability health:** truthful service/CLI/UI reporting for registration, delivery, loss, correlation, policy, response, and validation state.

## 7. Definition of success

Sentinel is ready to claim integrated endpoint protection only when it can demonstrate, on supported Windows builds:

- required collectors and callbacks register successfully and report truthful health;
- registry and process events are attributed to stable process identities;
- policy decisions are consistent across UI, CLI, service, and native event paths;
- memory scans report exactly what was and was not inspected;
- response actions are authorized, explainable, auditable, and recoverable;
- driver and service survive defined restart, upgrade, uninstall, and stress scenarios;
- signed intelligence updates are provenance-checked and rollback-safe; and
- independent VM test evidence supports every advertised kernel capability.

**North star:** Sentinel should become a coherent endpoint protection system—not a desktop scanner with a collection of disconnected security features.
