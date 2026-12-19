# File-by-File Competitive Source Review and Integration Plan

**Review date:** 2026-12-19  
**Target:** Sentinel AV, `zikani/simple_antivirus`  
**Reference source trees:** independently reviewed external reference implementations

This is a source-architecture review of the current default branches, not a malware-detection benchmark or Windows runtime certification. The review distinguishes code present in a repository from capabilities demonstrated on a supported Windows build. external reference implementation and external reference implementation are reviewed as separate reference architectures: external reference implementation is the closer Windows real-time/kernel comparator; external reference implementation is the stronger modular scanning/archive/plugin comparator.

## 1. Executive findings

1. **Sentinel's strongest engineering base is its safety-conscious scan and policy architecture.** Its orchestrator uses bounded detector execution and timeout handling; YARA loading is versioned and digest-cached; memory inspection has explicit byte/region limits and coverage/completeness reporting; archive scanning is plugin-registry based with resource budgets; intelligence updates include signature verification, anti-rollback and last-known-good recovery.
2. **external reference implementation has a more integrated Windows protection workflow in its application code.** external Windows reference module, external Windows reference module, external Windows reference module, external Windows reference module and external Windows reference module combine process discovery, process scanning, driver lifecycle, event interpretation and user-facing protection controls. Its driver-facing event vocabulary includes registry operations and process/thread access operations. This is a useful integration reference, not proof that every operation is reliable or safe under all Windows versions.
3. **external reference implementation's major advantage is breadth and maturity of its scanning plugin architecture.** `k2scanner.py`, `k2engine.py`, `k2plugin_base.py`, `k2yara.py`, `k2updater.py` and the format plugins form a broad, extensible scanning system. Sentinel already has many archive plugins, so the priority is not indiscriminate format-count expansion; it is parity testing, robust parser behaviour, plugin lifecycle consistency and detection quality.
4. **Sentinel's central gap remains proven end-to-end integration.** The presence of native driver code, service IPC, WFP policy code, Python bridges and UI controls does not prove live interception or blocking. Controlled Windows VM evidence is still required for file, registry, process and network enforcement.
5. **Do not transplant code or copy rule databases.** Use design patterns and independently implement compatible capabilities. Check licenses, provenance and rule/data redistribution terms before importing any third-party component or intelligence feed.

## 2. File-by-file comparison

Status labels: **Advantage** = stronger source implementation or broader visible coverage; **Mixed** = different strengths; **Validation gap** = Sentinel has code but runtime proof is not established by source inspection.

### A. Scan orchestration and verdicts

| Sentinel file | external reference implementation reference | external reference implementation reference | Finding and integration action |
|---|---|---|---|
| `sentinel/engine/orchestrator.py` | external Windows reference module, external Windows reference module | external scanning reference module, `k2engine.py` | Sentinel has explicit bounded execution, timeouts, isolation hooks and structured scan stages. external reference implementation has a tightly integrated product scan lifecycle. external reference implementation has a mature high-level scanner/engine abstraction. Keep Sentinel's safety controls; add end-to-end scan-session lifecycle tests, deterministic cancellation, per-stage telemetry and parity fixtures. |
| `sentinel/engine/verdict.py`, `sentinel/engine/models.py` | external Windows reference module, external Windows reference module, external Windows reference module | `k2scanner.py`, `k2engine.py` | Sentinel's structured evidence and completeness semantics are a good foundation. Ensure all detectors produce normalized evidence and that incomplete inspection cannot silently become clean. Add cross-detector verdict conflict tests and evidence provenance. |
| `sentinel/engine/detection/hash_engine.py`, `signature_engine.py` | external Windows reference module | `k2engine.py`, signature databases/plugins | Compare actual hash algorithms, lookup complexity, update freshness, duplicate handling and false-positive policy. Do not equate database row count with detection quality. Build a reproducible, licensed corpus benchmark. |
| `sentinel/engine/detection/yara_engine.py` | external Windows reference module | `k2yara.py`, YARA-backed plugins | Sentinel has stronger visible rule compilation isolation/fallback, metadata integration, digest caching and health reporting. external reference implementation exposes both file and process YARA entry points. external reference implementation supports source, compiled and archive-packaged YARA rules with per-plugin namespacing. Add compiled-rule ingestion where safe, namespaced multi-source loading, process-memory rule coverage tests, and explicit failed-rule accounting. |
| `sentinel/engine/scanning/memory_scanner.py` | external Windows reference module, external Windows reference module | No directly equivalent general Windows process-memory workflow identified in reviewed external reference implementation core | Sentinel has bounded memory-region acquisition, completeness and coverage reporting. external reference implementation visibly connects YARA matching to process IDs and real-time process handling. Close the integration gap by validating Windows acquisition, architecture/WOW64 handling, access-denied reporting, process-generation identity, cancellation and scan-to-response correlation. Never label inaccessible regions clean. |
| `sentinel/engine/detection/static_analyzer.py`, `authenticode.py`, `heuristic_engine.py`, `onnx_classifier.py` | external Windows reference module, external Windows reference module, `Engine/Properties/scanner.py`, `predict_onnx.py` | external scanning reference module | external reference implementation and external reference implementation expose substantial PE-focused analysis paths. Sentinel has modular analyzers and an ONNX slot, but parity depends on feature coverage, malformed-PE resilience and evaluated model quality. Build a PE feature matrix and labelled benchmark before expanding ML. |

### B. Windows real-time and native integration

| Sentinel file | external reference implementation reference | Finding and integration action |
|---|---|---|
| `sentinel/engine/integrations/windows_events.py` | external Windows reference module, external Windows reference module, external Windows reference module | Sentinel has a substantial correlation layer: process instances are keyed by PID plus creation time, event normalisation, sequence/replay metrics, policy cache and incident/response coordination. external reference implementation demonstrates a direct product workflow for process discovery, process observation and threat history. Prove the Sentinel event path with live create/exit/image-load/file/registry events, PID reuse tests, dropped-event reconciliation and stable identity tests. |
| `sentinel/engine/integrations/windows_service.py` | external Windows reference module, external Windows reference module | Sentinel has a versioned, bounded protocol, payload validation, explicit policy modes and health/message types. external reference implementation has concrete Filter Manager service/client lifecycle and event interpretation in its Windows-specific code. Audit the full connection lifecycle: authentication/authorization, reconnect, queue overflow, service restart, stale policy, malformed frames and native/Python ABI agreement. |
| `native/sentinel_minifilter/src/minifilter.c` | external reference implementation driver implementation surfaced through external Windows reference module and `Plugins/Filter/DriverCommon.h` | Sentinel's driver source documents telemetry-first callbacks, bounded ring/cache and no expensive scanning in kernel. external reference implementation's user-mode driver client exposes a broader operation vocabulary (file, registry, process/thread access). Sentinel should first validate the callback registration and event path it actually implements, then add narrowly scoped operations only with explicit threat model and VM tests. |
| `sentinel/engine/integrations/registry_policy.py` | external Windows reference module registry request map; external Windows reference module | Sentinel has a richer user-mode policy model: hive and operation types, provenance, expiry, precedence, signer/path trust checks, simulator and rollback concepts. external reference implementation exposes operation-specific registry requests in its driver event interpretation and product workflow. Main gap is proven native callback delivery and exact operation metadata mapping. Build an operation-by-operation contract matrix before enforcement. |
| `native/sentinel_wfp/src/wfp_callout.c`, `sentinel/engine/integrations/windows_service.py` WFP bridge | external Windows reference module, external Windows reference module network/process monitoring | Sentinel has a WFP policy/rule contract and service control path. Source presence does not prove a functioning WFP classify path. Prove ALE_AUTH_CONNECT V4/V6 registration, classify decision, flow attribution, policy updates, timeout/disconnect behaviour, emergency revert and network performance in a disposable VM. |
| `sentinel/engine/integrations/process_graph.py`, `event_normalizer.py`, `incident_timeline.py` | external Windows reference module, external Windows reference module | Sentinel's explicit event graph and normalisation are promising. external reference implementation's process and threat-history integration is more visibly connected to its realtime workflows. Connect every native event to one canonical process generation and incident timeline; test missing parent, PID reuse, image path changes and partial telemetry. |

### C. Intelligence, archives and updates

| Sentinel file | external reference implementation reference | Finding and integration action |
|---|---|---|
| `sentinel/engine/intelligence/updater.py`, `manifest.py`, `transport.py`, `validator.py` | external scanning reference module, `k2security.py` | Sentinel has a stronger visible signed-manifest/anti-rollback/atomic last-known-good design. external reference implementation has a clear update module and SHA-256-based file update checks. Retain Sentinel's trust model; add freshness SLAs, source health, revocation tests, staged rollout, delta update measurements and recovery tests. |
| `sentinel/engine/intelligence/definitions.py`, `clamav_importer.py`, `family_classifier.py` | external reference implementation plugin and signature data model | Sentinel needs consistent provenance and licence metadata per source/rule, expiry and revocation handling, deduplication and quality metrics. Keep third-party definitions segregated by source and terms. |
| `sentinel/engine/scanning/archive_scanner.py` and `sentinel/engine/scanning/archive/*` | external scanning reference module, `k2plugin_base.py`, external scanning reference module | Sentinel already has a broad plugin registry and explicit resource budgets (depth, entries, expanded bytes, compression ratio and timeout). external reference implementation has a broad format-specific plugin ecosystem and mature engine interfaces. Prioritise differential corpus tests, nested-archive handling, encrypted/unsupported outcomes, parser fuzzing, decompression bombs and archive metadata/embedded-script coverage—not merely adding more extensions. |
| `sentinel/engine/detection/document_analyzer.py`, `script_analyzer.py`, `elf_analyzer.py` | external reference implementation plugins including `ole.py`, `macro.py`, `pdf.py`, `script.py`, `elf.py`, `macho.py`, `dex.py` | external reference implementation's format-specific plugin surface is a useful breadth reference. Create a format-to-detector coverage matrix and add missing high-value parsers only where safe dependencies and test corpora exist. |

### D. Product integration and reliability

| Sentinel area | external reference implementation/external reference implementation reference | Finding and integration action |
|---|---|---|
| `sentinel/core/realtime.py`, `sentinel/app.py`, `sentinel/ui/*` | external reference implementation `external reference implementation.py`, external Windows reference module, external Windows reference module, external Windows reference module | external reference implementation shows a more tightly joined Windows product lifecycle across startup, realtime switches, driver status, process protection and UI. Sentinel should make UI state a projection of authoritative service health, never an independent toggle. |
| `sentinel/engine/diagnostics.py`, `protection_health.py`, `capability_registry.py` | external reference implementation external Windows reference module, driver health methods | Sentinel should expose capability-level states: unavailable, installed, registered, connected, delivering, enforcing, degraded, and VM-validated. Do not collapse these into a single “protected” boolean. |
| `tests/integration/test_windows_kernel_pipeline.py`, native contract tests | external reference implementation `Tests/test_driver_reliability.py` and system-operation tests | Both need real Windows test evidence. Sentinel's current contract tests cannot substitute for live WDK/Filter Manager/WFP runtime tests. Add isolated VM automation and publish artifacts for each supported Windows version. |

## 3. Priority integration plan

### Phase 0 — Evidence and baseline (first)
- Freeze a reviewed commit and record exact source SHAs for the Sentinel repository and any separately reviewed reference materials.
- Run Sentinel's full CI and native contract tests; record failures rather than silently skipping them.
- Build a capability matrix with columns: code exists, unit-tested, native build, runtime-registered, events delivered, policy evaluated, block demonstrated, recovery tested.
- Build a Windows VM test harness with snapshots, test-signing instructions, crash dump collection, Driver Verifier profile and automatic rollback.
- Establish benign and malicious test corpora with clear provenance and safe test artefacts.

**Exit gate:** reproducible green baseline and no “implemented” label for unvalidated runtime stages.

### Phase 1 — Complete the Windows event pipeline (highest priority)
1. Validate service start/stop and minifilter/WFP registration with truthful health reporting.
2. Validate native/Python protocol structure sizes, version negotiation, payload limits, client identity and access control.
3. Add monotonically increasing event sequence IDs, queue-loss counters and reconnect reconciliation if any event path lacks them.
4. Map each native event operation to a typed normalized event and test the mapping.
5. Correlate file, registry, process and image-load events to PID + creation time and file identity.
6. Test service crash/restart, driver disconnect/reconnect, stale policy, malformed messages and backpressure.

**Exit gate:** all events in the test matrix are delivered and attributed, with measured loss and deterministic recovery.

### Phase 2 — Registry protection, safely
1. Produce a contract table for create/open/set/delete/rename/security/restore operations, including exact callback class and pre/post semantics.
2. Verify callback registration status and deregistration; make failure visible to health and prevent false “active” state.
3. Preserve value type/data, security descriptor and rename semantics in audit records and rollback snapshots.
4. Add benign OS/software workload tests and persistence-technique tests.
5. Keep audit-only until false-positive, rollback and restart tests pass; then introduce opt-in block rules for known-malicious, narrowly scoped cases.

**Exit gate:** deterministic operation-specific audit records and tested rollback, with no unhandled benign workload regressions.

### Phase 3 — File-system enforcement
1. Test create/write/rename/delete/cleanup and image execution intent, including paging I/O, reparse points, alternate streams and network shares where supported.
2. Verify requestor process identity and file identity at decision time; reject stale cache entries.
3. Keep expensive scanning in user mode; kernel only performs bounded metadata capture and cached, deadline-bounded decisions.
4. Validate timeout fallback, queue saturation, unload and service outage.
5. Run Driver Verifier and stress/reboot/uninstall tests in disposable VMs.

**Exit gate:** documented, repeatable file event delivery and narrow block tests with no unresolved crash/deadlock/resource leak.

### Phase 4 — Process and memory protection
1. Complete process create/exit/image-load lifecycle and PID-generation identity.
2. Add process reputation using signer verification, canonical path, file identity, hash, parent chain and policy provenance.
3. Integrate bounded memory YARA with per-region coverage, access-denied and timeout outcomes.
4. Test x86/x64/WOW64, protected processes, process exit during scan, PID reuse and memory mutation during acquisition.
5. Add containment only after identity revalidation and explicit policy authorization.

**Exit gate:** reproducible process and memory evidence, honest incomplete coverage, and reversible containment.

### Phase 5 — Network protection
1. Validate WFP provider, sublayer, callout and filter registration.
2. Prove IPv4 and IPv6 classify and block behaviour with controlled traffic.
3. Attribute flows to process identity and correlate DNS/IP/port intelligence without blocking on weak attribution.
4. Test service loss, timeout, policy replacement, emergency revert and throughput/latency.
5. Keep audit/telemetry as default until the independent block gate passes.

**Exit gate:** measured IPv4/IPv6 enforcement and recovery under service/driver faults.

### Phase 6 — Detection and scanning parity
1. Differentially test Sentinel against independently licensed reference datasets on the same corpus and record true/false positives, false negatives and unsupported outcomes.
2. Differentially test Sentinel across PE, script, memory and real-time scenarios using safe test fixtures.
3. Improve PE parsing and feature coverage before training or shipping new models.
4. Add YARA source/compiled/archive loading with provenance and namespace isolation.
5. Fuzz archive, PE, document and script parsers; add regression fixtures for every crash or missed detection.
6. Measure scan speed, CPU, memory, archive expansion and cache correctness.

**Exit gate:** measured detection/compatibility improvement, not rule-count growth.

### Phase 7 — Commercial readiness
- Driver signing/attestation and supported Windows matrix.
- SBOM, build provenance, reproducible release process and signed installers/updates.
- GPL-3.0 and third-party licence review, rule-feed redistribution rights and notices.
- Privacy and retention policy for process/network telemetry.
- Upgrade, rollback, uninstall, recovery and support procedures.

## 4. Recommended implementation order

**Do next:** Windows native registration + event delivery proof → registry operation mapping → file minifilter runtime proof → process identity/telemetry → memory YARA integration → WFP classify/block proof.

**Do not do next:** broad default-deny kernel rules, more UI toggles, large signature-count expansion, or ML model expansion without measured training/evaluation data.

## 5. Definition of done

A feature is not “integrated” until its code path is connected, its failure modes are explicit, its tests pass, and the corresponding supported Windows VM scenario demonstrates the claimed behaviour. For enforcement, record the exact OS build, driver/service versions, policy version, test input, observed decision, event/health logs, performance impact and recovery result.

