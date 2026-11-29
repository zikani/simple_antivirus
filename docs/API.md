# API Documentation

Public API reference for **Sentinel Core (`sentinel.engine`)** and desktop adapters (`sentinel.core`).

---

## Standalone Engine API (`sentinel.engine`)

Zero PyQt6 or GUI dependencies — usable in CLI tools, tests, services, and scripts.

### `SentinelEngine` (`sentinel/engine/api.py`)

```python
from pathlib import Path
from sentinel.engine.api import SentinelEngine, ScanProfile, ScanRequest

engine = SentinelEngine.default()

request = ScanRequest(
    target=Path("sample.exe"),
    profile=ScanProfile.STANDARD,
    max_workers=4,
    scan_archives=True,
    yara_enabled=True,
)

result = engine.scan(request, progress_callback=lambda p: print(p.percent, p.current_file))

print(result.summary)
for item in result.files:
    print(item.path, item.status.value, item.verdict.value)
    for ev in item.evidence:
        print("  ", ev.engine, ev.strength.value, ev.description)
```

#### Methods
- `SentinelEngine.default(definitions_db_path=None, cache=None) -> SentinelEngine`
- `engine.scan(request: ScanRequest, *, progress_callback=None) -> ScanResult`
- `engine.scan_file(path: Path | str, *, use_cache=True, yara_enabled=True, scan_archives=True) -> FileScanResult`
- `engine.register_detector(detector: Detector) -> None`
- `engine.remove_detector(name: str) -> bool`
- `engine.clear_cache() -> int`

---

### Core Contracts (`sentinel/engine/models.py`, `config.py`)

- `ScanProfile`: `QUICK`, `STANDARD`, `DEEP`, `CUSTOM`
- `FileOutcome`: `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `TEST_ARTIFACT`, `SKIPPED`, `UNSUPPORTED`, `INACCESSIBLE`, `ERROR`, `CANCELLED`
- `Verdict`: `CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `TEST_ARTIFACT`, `UNKNOWN`
- `EvidenceStrength`: `WEAK_CONTEXT`, `MODERATE`, `STRONG`, `DEFINITIVE`
- `DetectionEvidence(engine, engine_version, identifier, category, strength, description, file_hash, source, definition_version, metadata)`
- `CancellationToken`: `.cancel()`, `.is_cancelled`
- `ScanRequest`: Enforces hard ceilings (`max_file_size_mb <= 512`, `max_workers <= 8`, `max_archive_depth <= 5`, `max_archive_expanded_bytes <= 256 MB`, `max_archive_entries <= 1000`, `max_compression_ratio <= 100.0`, `archive_timeout_seconds <= 30.0`).
- `ScanSummary`: Tracks `total_seen`, `scanned`, `clean`, `malicious`, `suspicious`, `test_artifact`, `skipped`, `unsupported`, `inaccessible`, `error`, `cancelled`, `cached_hits`, `duration_seconds`, `engine_version`, `definition_version`, `verdict_policy_version`.

---

### Pluggable Detectors (`sentinel/engine/detection/`)

Implement `BaseDetector` or the `Detector` protocol (`inspect(context: FileContext) -> list[DetectionEvidence]`):
- `HashDetector`: Streaming SHA-256 matching with provenance + EICAR test artifact detection.
- `YaraDetector`: Isolated rule compiler/matcher with per-rule validation and `compile_errors` diagnostics.
- `PEStaticAnalyzer`: Bounds-checked pure-Python PE parser (section entropy, Authenticode directory check, injection API context).
- `ScriptStaticAnalyzer`: Static non-executing inspection for `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.py`, `.hta`, `.wsf`.
- `SignatureIndicatorDetector`: Magic-vs-extension mismatch detection & weak contextual extension indicators.
- `HeuristicDetector`: Normalized drop-folder + size contextual evidence.

---

### Intelligence & Signed Updates (`sentinel/engine/intelligence/`)

- `DefinitionStore`: Thread-safe SQLite repository storing verified SHA-256 definitions (`source`, `identifier`, `version`, `review_status`) and validated YARA rules.
- `DefinitionManifest`: Signed manifest payload supporting `Ed25519` and `HMAC-SHA256`, expiry validation, and canonical SHA-256 checksums.
- `DefinitionUpdater`: Verifies signatures before staging, blocks downgrade rollbacks (`RollbackProtectionError`), preserves last-known-good snapshots (`restore_last_known_good()`), validates HTTPS URLs, and logs update history.

---

### Recoverable Quarantine (`sentinel/engine/response/`)

- `RecoverableQuarantineService`:
  - `isolate(file_path, *, verdict, reason, evidence=None, remove_source=True) -> QuarantineEntry`
  - `restore(entry_id, *, overwrite=False) -> Path` (verifies AES-GCM payload & SHA-256; raises `QuarantineCollisionError` if target exists)
  - `delete(entry_id, *, confirmed=False) -> bool`
  - `verify_entry_integrity(entry_id) -> bool`
  - `reconcile_incomplete(service) -> RecoveryReport`

---

## Desktop Service Adapters (`sentinel.core`)

Preserved compatibility layer for the PyQt6 UI:
- `SettingsStore` (`sentinel/core/settings.py`)
- `ScanEngine` (`sentinel/core/scanner.py` — `QThread` wrapper around `SentinelEngine`)
- `RealTimeProtection` (`sentinel/core/realtime.py` — debounced `watchdog` bounded queue adapter with `get_statistics()` error/drop metrics)
- `QuarantineManager` (`sentinel/core/quarantine.py` — `RecoverableQuarantineService` facade synchronized with `sentinel.db`)
- `SignatureDatabase` & `SignatureChecker` (`sentinel/core/signature_db.py`, `signatures.py`)
- `ScanScheduler`, `Database`, `ModuleManager`, `ActivityLogger`

---

## Windows Service & Event Integrations (`sentinel.engine.integrations`)

PyQt6-independent adapters connecting the native service / mock driver event stream into `SentinelEngine`:

- `ProtocolValidator`: `validate_message()`, `validate_policy_snapshot()`, `encode_frame()`, `decode_frame()` (strict `protocol_version == 1`, `<= 4096`-byte payload ceiling, anti-rollback policy enforcement).
- `WindowsServiceBridge`: Bounded queue, client authorization checks, disconnect & overflow counters, policy snapshot updates (`apply_policy()`), and `get_health() -> ServiceHealth`.
- `MockDriverEventSource`: Emits valid bounded `DriverMessage` events for headless testing.
- `WindowsEventCorrelator`: Coalesces identical rapid events, correlates `correlation_id` sequences, revalidates live disk `(size_bytes, mtime_ns, inode)` before and after scanning to defeat TOCTOU file replacement, and enforces finite scan deadlines.
- `WindowsPolicyEngine`: Evaluates `PolicyMode` (`telemetry_only`, `audit_only`, `controlled_enforce`) with a short-lived identity-keyed decision cache and fail-safe timeout fallbacks (`allow_and_log`, `audit_and_queue`).

