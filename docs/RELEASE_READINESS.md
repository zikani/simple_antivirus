# Sentinel Security Suite — Release-Readiness Checklist & Validation Ledger

This ledger tracks the Sentinel 2.0 reliability gates from `plan.md` Sections 2, 4, and 5 using standardized delivery statuses:
**Validated**, **Implemented not validated**, **In progress**, **Not started**, **Blocked**, or **Deferred**.

---

## 1. Core P0 Reliability & Security Gates (Linux / Cross-Platform Software)

| Gate | Owner Module(s) | Status | Verification Evidence | Known Limitations |
|---|---|---|---|---|
| **Verdict-to-Action Policy Matrix** | `sentinel/engine/verdict.py`, `sentinel/engine/integrations/incident_timeline.py`, `sentinel/core/scanner.py`, `sentinel/core/realtime.py`, `sentinel/ui/pages/scans_page.py` | **Validated** | `VerdictPolicy.evaluate`, `is_action_allowed`, `UnifiedResponseCoordinator`, and adversarial matrix tests prove weak/contextual signals, EICAR test artifacts, unverified identities, and incomplete outcomes cannot trigger automatic quarantine, blocking, or permanent deletion. | Legacy `ScanEngine._scan_file()` retained strictly for direct unit tests; production scans execute through `SentinelEngine.scan()`. |
| **Inspection Completeness Propagation** | `sentinel/engine/models.py`, `sentinel/engine/orchestrator.py`, `sentinel/core/models.py`, `sentinel/core/scanner.py`, `sentinel/service/job_manager.py`, `sentinel/cli/main.py`, `sentinel/ui/pages/scans_page.py`, `sentinel/ui/pages/status_page.py` | **Validated** | Skipped, inaccessible, error, unsupported, and cancelled outcomes propagate end-to-end across orchestrator, CLI exit codes (`EXIT_INCOMPLETE=2`), REST `ScanJob` (`inspection_complete`, `completeness`), desktop `ScanReport`, and Status/Scans UI banners without silently collapsing to clean. | Live filesystem TOCTOU edge cases under kernel oplocks remain platform-dependent on Windows. |
| **Single Authoritative Definition Store** | `sentinel/engine/intelligence/definitions.py`, `sentinel/core/signature_db.py`, `scripts/validate_definitions.py` | **Validated** | `DefinitionStore` is the authoritative SQLite store with cache invalidation by definition digest and YARA digest; `SignatureDatabase` acts as a synchronized compatibility view; `validate_definitions.py --check-docs` enforces corpus metadata (`v1.3.4`: 60,000 SHA-256, 515 YARA rules, 433 indicators). | Upstream feed provenance/licensing audit must be re-run before every published definition bundle. |
| **Authoritative Recoverable Quarantine** | `sentinel/engine/response/quarantine.py`, `sentinel/core/quarantine.py`, `sentinel/engine/response/remediation.py`, `sentinel/engine/response/recovery.py` | **Validated** | AEAD-encrypted vault + HMAC metadata + hash-chained `ResponseAuditLog`; `QuarantineManager` reconciles directly against `RecoverableQuarantineService`; includes reversible `RegistryBackupRemediation` snapshot strategy. | Re-scanning restored files through external AMSI/kernel drivers requires native Windows integration. |
| **Signed Update & Crash Recovery** | `sentinel/engine/intelligence/updater.py`, `sentinel/engine/intelligence/manifest.py`, `sentinel/engine/intelligence/transport.py` | **Validated** | Ed25519 verification, anti-rollback protection, key/rule revocation, `reconcile_interrupted_updates()` temp cleanup, SQLite `PRAGMA quick_check` before promotion/LKG restore, and LKG rollback recovery. | Signing private keys must remain strictly outside the endpoint and CI workspace. |
| **Local Daemon API Hardening** | `sentinel/service/server.py`, `sentinel/service/job_manager.py` | **Validated** | Loopback-only default bind (`127.0.0.1`), constant-time Bearer token check, fixed `Content-Length` enforcement, 15s socket timeout, symlink/size rejection on scan targets & `pubkey_file`, bounded `/api/v1/capabilities`, `/api/v1/timeline`, and `/api/v1/scan/process` validation. | Remote opt-in mode (`allow_remote=True`) requires explicit TLS termination / reverse proxy outside Sentinel. |
| **Bounded Memory YARA & Coverage Reporting** | `sentinel/engine/scanning/memory_scanner.py`, `sentinel/engine/detection/yara_engine.py`, `sentinel/engine/orchestrator.py`, `sentinel/cli/main.py` | **Validated** | Memory-scoped YARA matching (`scope="memory"` vs `"file"`), cooperative `CancellationToken`, `create_time_100ns`, `coverage_ratio`, skipped-protection & timeout counts, weak-context containment gate, and thread priority throttling. | Windows `ReadProcessMemory` live handle scanning requires `SeDebugPrivilege` for protected system processes. |
| **Capability Registry & Transport Hardening** | `sentinel/engine/integrations/capability_registry.py`, `sentinel/engine/integrations/windows_service.py`, `sentinel/engine/integrations/event_normalizer.py` | **Validated** | Machine-readable capability truth axes (`implemented`/`supported`/`registered`/`running`/`healthy`/`validated`), `gcc` C-header ABI `offsetof` verification (`BinaryProtocolCodec.abi_layout()`), deterministic `event_id`, sequence gap/loss/replay tracking, and schema `2.0.0` normalizer. | Live Win32 named-pipe throughput & kernel reconnect behavior requires live Windows VM testing. |
| **Generation-Safe Process Graph & Audit-First Registry Engine** | `sentinel/engine/integrations/process_graph.py`, `sentinel/engine/integrations/registry_policy.py`, `sentinel/engine/integrations/incident_timeline.py`, `sentinel/engine/behavioral/persistence_monitor.py` | **Validated** | `(pid, create_time_100ns)` parent-child graph with bounded exited LRU, non-registry-disk-lstat routing, curated MITRE-mapped registry rules (`enforce_mode=False` default), `RegistryEventSimulator`, and bounded `IncidentTimeline`. | Kernel `CmRegisterCallbackEx` / `ObRegisterCallbacks` enforcement requires signed Windows driver validation. |
| **Automatic In-Place Disinfection** | `sentinel/engine/response/remediation.py` (`AutomaticDisinfectionRemediation`) | **Deferred** | Fail-closed plan/execute stub returning unsupported reason until format-specific disinfection parsers are independently verified. | Intentionally disabled to avoid corrupting host binaries/documents. |

---

## 2. External Windows WDK / HLK / Microsoft Partner Gates

These items have user-mode/C contract bridges implemented in the codebase, **but must not be advertised as production-validated on Windows until executed on live Windows WDK/HLK runners**:

| Capability | Current Status | External Blocker / Required Evidence |
|---|---|---|
| **Kernel Minifilter (`native/`) Driver Signing & Stress** | **Implemented not validated** | Windows WDK compiler runner (warnings-as-errors), Static Driver Verifier, CodeQL, HLK/WHQL attestation signing, and 72-hour Driver Verifier VM stress testing. |
| **Windows Security Center (WSC/WESP) Registration** | **Blocked** (external program) | Microsoft Virus Initiative (MVI) enrollment, NDA WSC/WESP API access, Artifact Signing/WESP baseline, and independent AV lab certification. Sentinel currently remains read-only side-by-side (`Not registered`). |
| **ELAM Boot Driver, PPL Service Launch, COM AMSI, WFP Callout Registration** | **Implemented not validated** | Live Windows 10/11 clean-install, upgrade, uninstall, and Windows protection handover VM test matrices with signed binaries. |
| **Clean Install / Upgrade / Rollback / Uninstall Matrix** | **In progress** | Automated CI/packaging tests verify Inno Setup script + Nuitka layout; interactive Windows VM upgrade/downgrade and uninstaller recovery tests remain required pre-release. |

---

## 3. Baseline Release Evidence Checklist

Before tagging a production release:
- [ ] Run `python3 scripts/validate_definitions.py --check-docs` and confirm corpus counts and provenance match `README.md` / release notes.
- [ ] Run full automated suite (`pytest` on Windows and Linux runners) with 0 failures and publish JUnit / coverage reports.
- [ ] Run `ruff check main.py sentinel/ scripts/ tests/ --select E9,F63,F7,F82,F401,F541` with 0 errors.
- [ ] Generate CycloneDX 1.5 SBOM and verify third-party dependency licenses against GPL-3.0 obligations.
- [ ] Confirm signed Windows installer artifacts & SHA-256 checksums, plus truthful release-note capability boundaries (distinguishing user-mode active, audit-only, and implemented-not-validated kernel/MVI states).
