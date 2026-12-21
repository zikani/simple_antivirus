# Sentinel Architecture

This document describes the current repository architecture for **Sentinel Security Suite**. The authoritative protection implementation is the Python engine under `sentinel/engine/`; the PyQt6 desktop, CLI, and local service are adapters/entry points around it.

## 1. High-Level Layers

```text
Entry points
  main.py                         PyQt6 desktop application
  python -m sentinel.cli          Headless CLI
  python -m sentinel.service      Loopback REST service (127.0.0.1:8765)
        |
        v
Desktop/service adapters
  sentinel/core/                  Qt threads, settings, scheduler, compatibility views
  sentinel/service/               REST routing, job manager, scan workers
        |
        v
SentinelEngine public API
  sentinel/engine/api.py          Detector registry, scan entry points, updates,
                                  protection health, USB monitor factory,
                                  behavioral monitor factory, Windows parity bridge
        |
        v
Scan pipeline
  ScanOrchestrator                Discovery -> snapshot -> identity -> cache ->
                                  detectors -> archives -> verdict -> cache store
        |
        +--> detection/            Pluggable file detectors
        +--> scanning/             Traversal, snapshots, file identity, cache,
                                  workers, USB monitor, archive plugin registry
        +--> behavioral/           Runtime behavior telemetry engine
        +--> intelligence/         DefinitionStore, signed updates, manifests,
                                  transport, imported signature formats, family classifier,
                                  auto-updater
        +--> response/             Recoverable quarantine, tamper guard,
                                  watchdog, audit log, recovery reconciliation
        +--> integrations/         Windows service bridge, event correlator,
                                  policy engine, native-integration manager,
                                  Security Center registration
        |
        v
Persistence & native components
  %APPDATA%\Sentinel / ~/Sentinel  Runtime DBs, config, cache, quarantine, LKG
  native/                          Windows service host + minifilter WDK source
  protocol/                        IPC schemas and versioned message contracts
```

## 2. Repository Map

| Path | Responsibility |
| --- | --- |
| `main.py` | Desktop entry point; delegates to `sentinel.app.main()`. |
| `sentinel/app.py` | PyQt6 application bootstrap, settings/module wiring, main window creation. |
| `sentinel/ui/` | PyQt6 pages/widgets: status, scans, quarantine, firewall, VPN, privacy, performance, settings, shared controls. |
| `sentinel/core/` | Qt adapters (`scanner.py`, `realtime.py`, `database.py`, `settings.py`, `scheduler.py`), compatibility views (`signature_db.py`, `signatures.py`), quarantine adapter, modules, performance monitor. |
| `sentinel/cli/` | `python -m sentinel.cli` commands for version/status/scan/update/quarantine/USB/tamper/Windows/kernel workflows. |
| `sentinel/service/` | Local REST API server and asynchronous scan job manager. |
| `sentinel/engine/` | Framework-independent scanning and protection engine. |
| `sentinel/engine/detection/` | Detector implementations: hash, YARA, imported signature format, PE, ELF, script, document, heuristic, signature indicators, similarity. |
| `sentinel/engine/scanning/` | Target traversal, file snapshots/identity, bounded workers, scan cache, USB monitor, and archive/container plugins. |
| `sentinel/engine/behavioral/` | Process/file/network behavior monitoring and alert generation. |
| `sentinel/engine/intelligence/` | Authoritative SQLite definition store, signed update pipeline, manifest verification, HTTPS transport, imported signature formats, family classification, auto-updater. |
| `sentinel/engine/response/` | Recoverable quarantine vault, tamper protection, watchdog, audit log, recovery reconciliation. |
| `sentinel/engine/integrations/` | Windows service bridge, named-pipe transport, event correlator, policy engine, native-integration checks, Security Center registration. |
| `native/` | Windows service SCM host and `sentinel_minifilter` WDK driver source. |
| `protocol/` | Versioned schemas for native service / engine IPC. |
| `config/` | `default_config.json` shipped with source and packaged builds. |
| `data/` | `signatures.json` baseline definition package imported into `core_definitions.db`. |
| `assets/` | Generated icons/resources used by GUI and installers. |
| `docs/` | User/developer documentation, including kernel notes. |
| `packaging/` | Inno Setup script, Nuitka build scripts, SBOM generation, build requirements. |
| `scripts/` | Build, migration, benchmark, and maintenance utilities. |
| `tests/` | Unit, integration, security, packaging, protocol, and Windows contract tests. |

## 3. Engine Contracts

### Public API

`SentinelEngine` (`sentinel/engine/api.py`) is the stable Python entry point. It owns:

- `DefinitionStore` backed by `core_definitions.db`
- shared `ScanCache` backed by `scan_cache.db`
- detector registry and detector health telemetry
- `ScanOrchestrator`
- tamper lock and service watchdog
- optional Windows native capability manager

Core methods include `scan()`, `scan_file()`, `scan_buffer()`, detector registration/removal, `reload_definitions()`, signed definition update helpers, `create_usb_monitor()`, `create_behavioral_monitor()`, integrity verification, and protection-health reporting.

### Models and verdicts

`sentinel/engine/models.py` defines scan requests/results, file outcomes, evidence, detector health, inspection completeness, progress, and cancellation. `sentinel/engine/verdict.py` applies the versioned `VerdictPolicy`:

- `TEST_ARTIFACT` for recognized test artifacts such as EICAR
- `MALICIOUS` for definitive/strong verified evidence
- `SUSPICIOUS` for moderate/correlated evidence
- `CLEAN` only when required inspection completed without detection
- incomplete/error states are explicit and never silently collapse to clean

### Scan pipeline

`ScanOrchestrator.scan()` streams targets through bounded asynchronous pipelines:

1. **Discovery** — iterative traversal with exclusions and cancellation.
2. **Snapshot/read** — bounded file reads with size limits and cooperative cancellation.
3. **Identity** — magic-byte/header file-type identification.
4. **Cache lookup** — only for verified identities and complete prior results.
5. **Detector inspection** — per-detector timeouts, capability filtering, structured evidence, and health telemetry.
6. **Archive/container inspection** — recursive bounded plugin scans with depth/entry/byte/ratio/time limits.
7. **Identity revalidation** — detects mutation during scan and rejects inconsistent evidence.
8. **Verdict evaluation** — deterministic policy over deduplicated evidence.
9. **Cache store** — only complete, consistent, error-free results.

Detector errors, timeouts, unsupported archives, partial member inspection, inaccessible files, and snapshot inconsistency are represented in `FileScanResult` through status, completeness, stages, detector errors, and incomplete reasons.

## 4. Detection Modules

Default detectors registered by `SentinelEngine`:

| Detector | Purpose |
| --- | --- |
| `HashDetector` | Verified SHA-256 definition matching. |
| `YaraDetector` | Compiled YARA rule matching with definition-version attribution. |
| `SignatureIndicatorDetector` | Contextual/path/extension/behavioral indicators from definitions. |
| `HeuristicDetector` | Rule-based suspicious feature scoring. |
| `PEStaticAnalyzer` | Windows PE header/import/export/section analysis. |
| `SimilarityDetector` | Similarity/fuzzy hash comparisons. |
| `ELFStaticAnalyzer` | ELF header/section/symbol analysis. |
| `DocumentStaticAnalyzer` | PDF/OLE/Office/document risk indicators. |
| `ScriptStaticAnalyzer` | Script content and obfuscation indicators. |
| `imported-signature detector` | Optional imported signature format signature-set integration when available/configured. |

Detectors implement the `Detector` protocol or `BaseDetector` lifecycle (`initialize`, `reload`, `cleanup`, `health`, `inspect`). The orchestrator records detector ID/version/capabilities, call counts, detections, errors, timeouts, and latency.

## 5. Archive and Container Scanning

`sentinel/engine/scanning/archive_scanner.py` is a compatibility facade over `ArchivePluginRegistry`. Plugins cover:

- ZIP, 7z, RAR, TAR/GZIP/XZ/BZ2, CAB
- APK and OOXML/OLE2 office containers
- CHM/MSI installers
- DEB/RPM packages
- legacy archive formats (ARJ/LZH/ALZ/EGG/ACE through the legacy plugin)
- OneNote packages
- PyInstaller bundles
- NSIS/Inno/SFX installer containers

All archive inspection is bounded by configured depth, entry count, expanded bytes, compression ratio, timeout, and cancellation. Encrypted, corrupt, unsupported, symlinked, or partially inspected members produce explicit incomplete outcomes rather than clean results.

## 6. Threat Intelligence

`DefinitionStore` is the authoritative SQLite-backed definition repository (`core_definitions.db`). It stores:

- SHA-256 definitions with category/family/source/confidence/validation/provenance fields
- YARA rules with review/validation metadata
- contextual indicators
- update history and revoked keys

`data/signatures.json` is the bundled baseline seed (`v1.3.4`, `60,000` verified SHA-256 definitions, `515` YARA rules, and `433` contextual indicators). It is imported/synced into SQLite on engine startup; `signatures.db` remains a legacy compatibility store used by desktop adapters.

`DefinitionUpdater` and `AutomatedDefinitionUpdater` implement signed manifest/package verification, trusted Ed25519 keys, revoked-key checks, HTTPS transport, anti-rollback version checks, atomic activation, `definitions_lkg/` backups, and update audit history.

## 7. Response and Self-Defense

`sentinel/engine/response/` provides:

- `RecoverableQuarantineService` — encrypted/authenticated vault entries, journaled state transitions, verified restore, explicit unverified recovery, permanent deletion, and startup reconciliation.
- `TamperGuard` / `TamperProtectionLock` — integrity checks for definitions, quarantine, audit/policy artifacts, and self-defense state.
- `ServiceWatchdogMonitor` — heartbeat and service-health checks.
- audit/recovery modules for response events and incomplete-operation reconciliation.

Desktop `QuarantineManager` adapts these services to `sentinel.db` records while preserving verified-restore semantics.

## 8. Real-Time, USB, and Behavioral Protection

### Desktop real-time adapter

`sentinel/core/realtime.py` (`RealTimeProtection`) wraps `watchdog` filesystem events in a debounced Qt worker. It maintains watch handles, write-stability checks, persistent recovery state (`realtime_recovery.db`), self-exclusion for Sentinel data/quarantine paths, health reporting, and startup/dirty-directory reconciliation.

### USB monitor

`SentinelEngine.create_usb_monitor()` returns `USBMassStorageDaemon`, which probes removable volumes, emits connect/disconnect/scan events, auto-scans new drives through `SentinelEngine`, and raises BadUSB alerts for composite storage+HID indicators. Windows `WM_DEVICECHANGE` notifications can wake the monitor early.

### Behavioral monitor

`SentinelEngine.create_behavioral_monitor()` constructs `BehavioralMonitorEngine`, which consumes definition-backed suspicious ports and watches startup/process/file/network behavior for alert telemetry.

## 9. Windows Integration

Windows-specific code is isolated under `native/`, `protocol/`, and `sentinel/engine/integrations/`:

- `native/sentinel_service/` — Windows SCM host and named-pipe protocol endpoint.
- `native/sentinel_minifilter/` — WDK minifilter source for telemetry/enforcement hooks; production `.sys` builds require a Windows WDK environment.
- `windows_service.py` — `WindowsServiceBridge`, named-pipe transport, AMSI scan bridge, WFP network monitor bridge, process/obfuscation protection guard, ELAM boot-status verifier.
- `windows_events.py` — `WindowsEventCorrelator`, `WindowsPolicyEngine`, process/obfuscation checks, and `Windowsbuilt-in Windows protectionParityManager`.
- `windows_security_center.py` — Windows Security Center provider registration helpers.

The engine treats native components as optional integrations. User-mode scanning, USB monitoring, behavioral telemetry, quarantine, updates, and desktop/CLI/service workflows remain usable when kernel/service components are unavailable.

## 10. Local Service and CLI

- `sentinel/service/server.py` — loopback HTTP API on `127.0.0.1:8765` by default.
- `sentinel/service/job_manager.py` — asynchronous scan job lifecycle and result retrieval.
- `sentinel/cli/main.py` — Typer/Argparse-style command surface for automation and diagnostics.

See [API.md](API.md) for endpoint and engine API details.

## 11. Runtime Data

`sentinel/utils/paths.py` resolves bundled resources and app data:

- Windows app data: `%APPDATA%\Sentinel`
- Non-Windows app data: `~/Sentinel`

Typical runtime files:

| Path | Purpose |
| --- | --- |
| `config.json` | User settings exported by `SettingsStore`. |
| `sentinel.db` | Desktop database: scan history, quarantine records, settings-related state. |
| `signatures.db` | Legacy compatibility signature DB synced with `core_definitions.db`. |
| `core_definitions.db` | Authoritative engine definition store. |
| `scan_cache.db` | Shared content/identity-aware scan cache. |
| `realtime_recovery.db` | Persistent real-time recovery queue/generation state. |
| `definitions_lkg/` | Last-known-good definition snapshots/backups. |
| `quarantine/` | Recoverable encrypted quarantine vault. |
| `tamper_lock.json` | Tamper-protection lock state beside the definition store. |

Bundled read-only resources remain under `data/`, `config/`, and `assets/` inside the source or packaged resource root.

## 12. Design Rules

1. `sentinel/engine/` must not depend on PyQt6 or `sentinel/ui/`.
2. Complex parsing, YARA, heuristics, and policy stay in user mode; native code is limited to service/minifilter integration boundaries.
3. Untrusted archives/files are bounded by size, depth, entries, bytes, ratio, time, and cancellation.
4. Incomplete inspection must remain visible through outcomes, completeness, stages, detector errors, and incomplete reasons.
5. Quarantine and definition stores are security boundaries; verify before restore/apply and preserve LKG recovery.
6. Desktop compatibility adapters must not become a second authoritative implementation; they delegate to engine services.
