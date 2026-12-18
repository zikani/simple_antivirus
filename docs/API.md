# Sentinel API Reference

This document covers the current public Python API, headless CLI, local REST service, desktop adapters, and Windows integration contracts.

---

## 1. Engine API — `sentinel.engine`

`SentinelEngine` (`sentinel/engine/api.py`) is the stable, PyQt6-independent entry point for scanning and protection services.

### Construction

```python
from pathlib import Path
from sentinel.engine.api import SentinelEngine

# Default engine: core_definitions.db + bundled signatures.json seed + shared scan cache
engine = SentinelEngine.default()

# Or explicit dependencies
engine = SentinelEngine(
    definitions_db_path=Path("core_definitions.db"),
    cache=None,
)
```

`SentinelEngine.default()` builds the standard detector set, `DefinitionStore`, `ScanCache`, `ScanOrchestrator`, tamper lock, watchdog, and system exclusions.

### Core scan methods

| Method | Description |
| --- | --- |
| `scan(request: ScanRequest, *, progress_callback=None) -> ScanResult` | Run a bounded multi-target scan with profiles, cache, archives, detectors, cancellation, and progress callbacks. |
| `scan_file(path, *, profile=ScanProfile.CUSTOM, use_cache=True, yara_enabled=True, scan_archives=True, detector_timeout_seconds=5.0) -> FileScanResult` | Convenience wrapper for one file. |
| `scan_buffer(data, *, filename="buffer.bin", source="memory", yara_enabled=True, behavioral_enabled=True, heuristic_sensitivity="medium", detector_timeout_seconds=5.0) -> FileScanResult` | Inspect an in-memory buffer (AMSI/IPC/extracted content). |
| `create_usb_monitor(*, auto_scan_on_connect=True, poll_interval_seconds=2.0, block_badusb_hid=True, on_event=None)` | Create a `USBMassStorageDaemon` bound to this engine. |
| `create_behavioral_monitor(*, watched_startup_dirs=None, poll_interval_seconds=3.0)` | Create a `BehavioralMonitorEngine` seeded from definition-backed suspicious ports. |

### Detector registry and health

| Method | Description |
| --- | --- |
| `register_detector(detector)` | Add a custom detector implementing `Detector`/`BaseDetector`. |
| `remove_detector(name_or_id) -> bool` | Remove by detector name or `detector_id`. |
| `get_detector_health() -> list[DetectorHealth]` | Detector state, capabilities, calls, detections, errors, timeouts, latency. |

Default detectors:

- `HashDetector` — verified SHA-256 matching
- `YaraDetector` — compiled YARA rules
- `SignatureIndicatorDetector` — contextual indicators
- `HeuristicDetector` — heuristic features
- `PEStaticAnalyzer` — PE static analysis
- `SimilarityDetector` — similarity/fuzzy hashing
- `ELFStaticAnalyzer` — ELF static analysis
- `DocumentStaticAnalyzer` — document/container risk indicators
- `ScriptStaticAnalyzer` — script/static indicators
- `ClamAVDetector` — optional imported signature scanning
- `ONNXPEClassifierDetector` — local SHA-256-verified ONNX / calibrated static PE classifier (`WEAK_CONTEXT`)

### Definitions and updates

| Method | Description |
| --- | --- |
| `reload_definitions() -> int` | Clear definition caches, reload detectors, clear scan cache. |
| `sync_baseline_definitions(json_path=None, *, force=False) -> bool` | Sync bundled `data/signatures.json` into `DefinitionStore`. |
| `update_definitions_from_file(manifest_path, *, public_key=None, trusted_keys=None, revoked_key_ids=None, hmac_secret=None, allow_rollback=False) -> UpdateResult` | Verify/apply a signed local manifest. |
| `update_definitions_from_url(url, *, public_key=None, trusted_keys=None, revoked_key_ids=None, hmac_secret=None, allow_rollback=False, timeout=15.0) -> UpdateResult` | Fetch/verify/apply a remote HTTPS manifest. |
| `verify_update_manifest(manifest_path, *, public_key=None, trusted_keys=None, revoked_key_ids=None, hmac_secret=None, allow_rollback=False) -> dict` | Dry-run manifest verification. |
| `get_update_history(limit=20) -> list[dict]` | Recent update/revocation audit events. |
| `create_auto_updater(*, public_key=None, trusted_keys=None, revoked_key_ids=None, hmac_secret=None, feed_url=None, local_manifest_dir=None, interval_seconds=3600.0) -> AutomatedDefinitionUpdater` | Build scheduled/on-demand updater wired to `reload_definitions()`. |
| `get_definition_health(*, max_age_days=30) -> dict` | Version, counts, freshness, lifecycle health. |
| `audit_definitions() -> dict` | Integrity, expiry, revocation, provenance quality checks. |
| `restore_definitions_lkg() -> bool` | Restore last-known-good definitions and reload. |

### Cache, health, and self-defense

| Method | Description |
| --- | --- |
| `clear_cache() -> int` | Clear both `scan_cache` and `archive_member_cache` tables. |
| `get_cache_stats() -> dict` | Entries, archive member entries, hits, misses, stores, corruption recoveries. |
| `preview_cure(path, *, target_member=None) -> CurePreview | None` | Check if safe PE overlay, script prepender, or ZIP member cure applies. |
| `cure_file(path, *, reason=..., target_member=None, rescan=True) -> CureResult` | Take AEAD vault snapshot, disinfect clean-room, and re-scan gate before replacing. |
| `rollback_cure(pre_cure_entry_id, *, overwrite=True) -> Path` | Restore exact pre-cure AEAD vault snapshot on disk. |
| `verify_authenticode(path) -> AuthenticodeResult` | Inspect `WIN_CERTIFICATE`/PKCS#7 framing and invoke `WinVerifyTrust` on Windows. |
| `get_protection_health(...) -> ProtectionHealth` | Aggregate detector, definition, cache, watchdog, native integration and parity state. |
| `get_self_defense_status() -> dict` | Tamper lock, watchdog heartbeat, integrity report. |
| `verify_integrity(*, quarantine_service=None, policy_path=None, repair=False) -> IntegrityReport` | Verify definitions, vault, audit/policy, and self-defense artifacts. |
| `shutdown()` | Stop realtime workers, correlator, detector pools, and owned resources. |

### Windows realtime/parity

| Member | Description |
| --- | --- |
| `realtime_protection_active` | Whether the Windows event correlator worker is running. |
| `start_realtime_protection() -> dict` | Connect `WindowsServiceBridge`/named-pipe transport and start `WindowsEventCorrelator`. |
| `stop_realtime_protection()` | Stop correlator and disconnect bridge. |
| Native capability telemetry | Live K1–K5 service, driver, AMSI, WFP, process callback and early-launch status where available. |

---

## 2. Core Models

### Enums

- `ScanProfile`: `QUICK`, `STANDARD`, `DEEP`, `CUSTOM`
- `FileOutcome`: `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `TEST_ARTIFACT`, `SKIPPED`, `UNSUPPORTED`, `INACCESSIBLE`, `ERROR`, `CANCELLED`
- `Verdict`: `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `TEST_ARTIFACT`, `UNKNOWN`
- `EvidenceStrength`: `WEAK_CONTEXT`, `MODERATE`, `STRONG`, `DEFINITIVE`
- `InspectionCompleteness`: complete/partial/failed/cancelled states
- `DetectorHealthState`: ready/degraded/failed states
- `ProtectionState`: active/degraded/failed protection aggregate

### Key dataclasses

- `ScanRequest` — targets, profile, exclusions, detector toggles, archive limits, worker limits, `CancellationToken`.
- `ScanResult` / `ScanSummary` — aggregate counts, duration, engine/definition/detector versions, digests, cancellation.
- `FileScanResult` — path, status/verdict, evidence, reason, completeness, stages, detector errors/IDs/versions, definition/YARA digests, resource limits, archive flag.
- `DetectionEvidence` — engine/version, identifier, category, strength, description, file hash, source, definition version, metadata.
- `DetectorHealth` — detector ID/name/version/capabilities/state/errors/latency counters.
- `ProtectionHealth` — aggregate protection state and reasons.

`ScanRequest` enforces hard ceilings for file size, workers, archive depth, expanded bytes, entry count, compression ratio, and detector/archive timeouts.

---

## 3. Example: Engine Scan

```python
from pathlib import Path
from sentinel.engine.api import SentinelEngine, ScanProfile, ScanRequest

engine = SentinelEngine.default()
try:
    request = ScanRequest(
        target=Path("sample.exe"),
        profile=ScanProfile.STANDARD,
        max_workers=4,
        scan_archives=True,
        yara_enabled=True,
    )
    result = engine.scan(
        request,
        progress_callback=lambda p: print(p.percent, p.current_file),
    )
    print(result.summary)
    for item in result.files:
        print(item.path, item.status.value, item.verdict.value, item.inspection_complete)
        for ev in item.evidence:
            print(" ", ev.engine, ev.strength.value, ev.description)
finally:
    engine.shutdown()
```

---

## 4. Headless CLI — `python -m sentinel.cli`

The CLI has no PyQt6 dependency and emits text or JSON (`--json`). Common global options include `--definitions-db`, `--cache-db`, `--vault-dir`, and `--json`.

### Commands

| Command | Purpose |
| --- | --- |
| `version` | Print engine version, definition version, hash/YARA counts. |
| `status` | Report protection health, definitions, detectors, cache, quarantine count. |
| `scan <target>` | Scan file/directory; supports `--profile`, `--no-cache`, `--no-archives`, `--no-yara`, `--max-workers`, `--progress`. |
| `update` | Baseline sync, local manifest apply, remote URL apply, or `--verify-only`; supports `--pubkey`, `--allow-rollback`, `--force-sync`. |
| `quarantine list` | List active or `--all` quarantine entries. |
| `quarantine restore <entry_id>` | Verified restore; `--overwrite`, `--unverified`, `--dest` for explicit recovery. |
| `cure [<target>]` | Backup-first PE overlay/script/ZIP cure (`--member`, `--no-rescan`, `--rollback-entry <id>`). |
| `usb status` | List detected removable storage devices. |
| `usb scan [--target <mount>]` | Scan USB devices or one mount path. |
| `usb watch [--interval N] [--cycles N] [--no-auto-scan]` | Poll arrivals/removals and optionally auto-scan. |
| `tamper status` | Inspect self-defense/tamper status. |
| `tamper verify` | Verify integrity, SDDL ACLs, and watchdog. |
| `tamper enable --passphrase <pass>` | Enable tamper lock. |
| `tamper disable --passphrase <pass>` | Disable tamper lock after passphrase verification. |
| `windows status` | Read-only Windows Security Center and built-in Windows protection diagnostics. |
| `windows capabilities` | Report OS/build support, MVI/signing eligibility, and compatible mode. |
| `protection health` | Report actual Sentinel engine, definition, detector, and kernel-mode health. |
| `kernel status/install/uninstall/start/stop/load-driver/unload-driver` | Manage native `SentinelService` and `sentinel_minifilter` on Windows. |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean / success |
| `1` | Threat(s) found |
| `2` | Incomplete inspection or cancellation |
| `3` | Error |

---

## 5. Local REST Service — `sentinel.service`

`SentinelLocalService` (`sentinel/service/server.py`) hosts an authenticated loopback REST API. `python -m sentinel.service` binds `127.0.0.1:8765` by default and starts the USB monitor; on Windows it also attempts the realtime protection bridge when native components are present.

### Authentication and binding

- All endpoints except `GET /api/v1/health` require `Authorization: Bearer <token>`.
- Non-loopback binds are refused unless `allow_remote=True`, which also requires an explicit `auth_token`.
- `SentinelLocalService` generates a random token when none is supplied. For programmatic use, pass `auth_token=` explicitly or read `service.auth_token` in-process.

```python
from sentinel.service import SentinelLocalService

with SentinelLocalService(host="127.0.0.1", port=8765, auth_token="dev-token") as svc:
    print(f"http://{svc.host}:{svc.port}")
```

### Endpoints

#### Unauthenticated

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/health` | `{status, engine_version}` |

#### Authenticated GET

| Path | Description |
| --- | --- |
| `/api/v1/status` | Engine version, protection health, definitions, detectors, cache, queue depth, USB status, optional native integration. |
| `/api/v1/protection/health` | Unified section-7 protection and OS capability health snapshot. |
| `/api/v1/capabilities` | Machine-readable capability truth matrix (`implemented`/`supported`/`registered`/`running`/`healthy`/`validated`). |
| `/api/v1/timeline` | Bounded incident/correlation timeline (`?limit=1..500&severity=...&stage=...`). |
| `/api/v1/diagnostics` | Redacted support diagnostics JSON (`?timeline_limit=1..200`, scrubs secrets/tokens/personal paths/content). |
| `/api/v1/scans` | List scan jobs. |
| `/api/v1/scans/{scan_id}` | Get one scan job. |
| `/api/v1/threats` | List recorded threats. |
| `/api/v1/definitions` | Definition health, quality audit, update history. |
| `/api/v1/quarantine` | Active quarantine entries. |
| `/api/v1/usb/status` | USB monitor status/devices/events. |
| `/api/v1/security/self-defense` | Tamper/self-defense status. |
| `/api/v1/security/windows-center` | Read-only Windows Security Center diagnostics and integration eligibility. |
| `/api/v1/windows/capabilities` | Windows Security Integration capability summary. |

#### Authenticated POST

| Path | Body / Description |
| --- | --- |
| `/api/v1/scans` | `{target, profile?, use_cache?, scan_archives?, yara_enabled?, max_workers?}` → `202` scan job. |
| `/api/v1/scans/{scan_id}/cancel` | Cancel a queued/running scan job. |
| `/api/v1/scan/process` | `{pid, max_regions?, max_bytes_per_region?, total_max_bytes?, include_readonly?, yara_enabled?}` → bounded user-mode process memory YARA scan. |
| `/api/v1/definitions/update` | `{file? or url?, pubkey_pem?/pubkey_file?, verify_only?, allow_rollback?, tamper_passphrase?, force?}` → verify/apply/baseline sync. |
| `/api/v1/quarantine/{entry_id}/restore` | `{overwrite?, unverified?}` → restore vault entry. |
| `/api/v1/quarantine/cure` | `{target, target_member?, reason?, rescan?}` or `{rollback_entry_id, overwrite?}` → AEAD backup-first cure or rollback. |
| `/api/v1/usb/scan` | `{mount_path?}` → scan connected USB devices or a specific mount. |
| `/api/v1/security/tamper-lock` | `{action: status|enable|disable|verify, passphrase?}` → tamper lock control. |
| `/api/v1/scan/buffer` | `{content_base64? or content?, filename?, source?, yara_enabled?}` → in-memory buffer scan. |

Request bodies are JSON objects capped at 1 MiB. Responses are JSON with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. When started with `clamd_port=` (`--clamd-port`), `SentinelLocalService` also hosts a loopback-only `ClamdCompatServer` (`PING`, `VERSION`, `SCAN`, bounded `INSTREAM <= 16 MiB`).

---

## 6. Desktop Adapters — `sentinel.core`

The desktop layer adapts engine services to PyQt6 without making the engine depend on Qt.

| Component | File | Role |
| --- | --- | --- |
| `SettingsStore` | `core/settings.py` | User settings, module toggles, exclusions, update URL/key path. |
| `Database` | `core/database.py` | `sentinel.db` persistence for scans/quarantine/settings-related state. |
| `ScanEngine` | `core/scanner.py` | `QThread` scan adapter around `SentinelEngine`. |
| `RealTimeProtection` | `core/realtime.py` | Watchdog-backed filesystem monitor, persistent recovery store, health/reconciliation. |
| `QuarantineManager` | `core/quarantine.py` | Desktop quarantine adapter over `RecoverableQuarantineService` + `sentinel.db` records. |
| `SignatureDatabase` | `core/signature_db.py` | Legacy compatibility DB view synced with `DefinitionStore`. |
| `SignatureChecker` | `core/signatures.py` | Compatibility checks used by older desktop paths. |
| `ScanScheduler` | `core/scheduler.py` | Scheduled scan definitions/execution. |
| `ModuleManager` | `core/modules.py` | Protection module toggles exposed to UI. |
| `PerformanceMonitor` | `core/performance.py` | Host health/junk/startup telemetry for Performance page. |

---

## 7. Archive Plugins

`ArchiveScanner` delegates to `ArchivePluginRegistry` (`sentinel/engine/scanning/archive/`). Supported container families include ZIP, 7z, RAR, TAR/GZIP/XZ/BZ2, CAB, APK, OOXML/OLE2, CHM/MSI, DEB/RPM, legacy archive formats, OneNote, PyInstaller, and NSIS/Inno/SFX installers.

Plugin outcomes preserve per-member status, traversal evidence, encrypted/corrupt/unsupported reasons, resource-limit hits, and partial-scan state. Nested scans reuse the same detector pipeline and budgets.

---

## 8. Windows Integration APIs

### Protocol (`sentinel/engine/integrations/`, `protocol/`)

- `ProtocolValidator` — versioned frame/message validation for native IPC.
- `WindowsServiceBridge` — bounded event queue, policy snapshots, health, reconnect/disconnect telemetry.
- `Win32NamedPipeTransport` — `\\.\pipe\SentinelCoreIPC` transport on Windows.
- `MockDriverEventSource` — deterministic event source for tests/headless development.
- `WindowsEventCorrelator` — event coalescing, correlation IDs, live TOCTOU identity revalidation, policy decisions.
- `WindowsPolicyEngine` — `telemetry_only`, `audit_only`, `controlled_enforce` modes.
- `Windowsbuilt-in Windows protectionParityManager` — aggregates ELAM, service, AMSI, WFP, Ob/Cm parity checks.
- `WindowsSecurityCenterBridge` — Security Center provider registration/query/default-AV helpers.

### Native components (`native/`)

- `native/sentinel_service/` — Windows SCM host for the named-pipe protocol.
- `native/sentinel_minifilter/` — WDK minifilter source for filesystem telemetry/enforcement.

Production driver/service binaries require Windows WDK/SDK and signing workflows; see `docs/kernel/DEVELOPMENT_ENVIRONMENT.md`.

---

## 9. Versioning Notes

- Application version: `sentinel/version.py` / `ENGINE_VERSION` context (`1.3.3` in this tree).
- Definition package baseline: `data/signatures.json` version `1.3.4`, schema `2.0` (`60,000` verified SHA-256 definitions, `515` YARA rules, `433` contextual indicators).
- Runtime definition store: `core_definitions.db` `engine_metadata.version`.
- GitHub release tag: independent published release version (dynamic README badge).

Do not treat the definition package version as a GitHub release tag.
