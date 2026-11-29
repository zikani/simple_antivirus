# API Documentation

Public API reference for Sentinel Security Suite's core modules and extension points.

---

## Core Services (`sentinel.core`)

### `SettingsStore` (`sentinel/core/settings.py`)

Manages persistent JSON configuration backed by `config/default_config.json`.

#### General Settings Properties
- `auto_quarantine: bool` — Automatically quarantine non-test threats when detected.
- `realtime_on_startup: bool` — Start `RealTimeProtection` on launch when `file_shield` is active.
- `start_minimized: bool` — Launch silently to the system tray.
- `minimize_to_tray: bool` — Hide to tray instead of exiting when closing the main window.
- `notifications: bool` — Display tray alerts on real-time detections.

#### Advanced Settings Properties
- `max_file_size_mb: int` — File size limit for scans (MB, default `100`).
- `scan_large_files: bool` — Scan files exceeding `max_file_size_mb`.
- `heuristic_sensitivity: str` — `"low"` (<50 KB), `"medium"` (<100 KB), or `"high"` (<2 MB).
- `yara_enabled: bool` — Enable/disable compiled YARA rules during scans.
- `behavioral_enabled: bool` — Enable/disable behavioral name & socket port matching.
- `scan_cache_enabled: bool` — Enable/disable in-memory `(path, size, mtime)` scan caching.
- `local_diagnostics: bool` — Log detailed scan roots and file counts locally.
- `excluded_folders: list[str]` — Excluded directory paths.
- `excluded_extensions: list[str]` — Normalized dot-prefixed extensions (e.g. `[".iso", ".vmdk"]`).
- `last_definition_update: str | None` — ISO timestamp of last definition verification.

#### Methods
```python
settings = SettingsStore()
settings.add_excluded_folder("/path/to/skip")
settings.remove_excluded_folder("/path/to/skip")
settings.get_module("file_shield") -> bool
settings.set_module("file_shield", True)
settings.all_modules() -> dict[str, bool]
settings.reset_defaults() -> None
settings.export_to(Path("backup.json")) -> None
settings.import_from(Path("backup.json")) -> None
```

---

### `SignatureDatabase` (`sentinel/core/signature_db.py`)

SQLite-backed definition store (`signatures.db`), automatically seeded from `data/signatures.json`.

```python
sig_db = SignatureDatabase(db_path: Optional[Path] = None, auto_seed: bool = True)
sig_db.version -> str
sig_db.yara_rules -> Optional[yara.Rules]
sig_db.get_summary() -> dict[str, int | str]
sig_db.reload(json_path: Optional[Path] = None) -> str
sig_db.add_hash(hash_value: str, category: Optional[str] = None) -> None
sig_db.add_known_malware_hash(hash_value: str, category: str) -> None
sig_db.add_yara_rule(rule_name: str, rule_content: str, enabled: bool = True) -> None
sig_db.vacuum() -> None
```

---

### `SignatureChecker` (`sentinel/core/signatures.py`)

Evaluates files against EICAR, MD5/SHA-256 hashes, YARA rules, behavioral patterns, extensions, and heuristics.

```python
checker = SignatureChecker(db: SignatureDatabase)

checker.check_eicar(file_path: Path) -> tuple[bool, str]
checker.check_hash(file_path: Path) -> tuple[bool, str]
checker.check_yara(file_path: Path) -> tuple[bool, str]
checker.check_behavioral_signature(file_path: Path) -> tuple[bool, str]
checker.check_suspicious_extension(file_path: Path) -> tuple[bool, str]
checker.check_double_extension(file_path: Path) -> tuple[bool, str]
checker.check_heuristic(
    file_path: Path,
    max_size_mb: int = 10,
    sensitivity: str = "medium",
) -> tuple[bool, str]

checker.classify_threat(
    file_path: Path,
    max_size_mb: int = 10,
    use_cache: bool = True,
    yara_enabled: bool = True,
    behavioral_enabled: bool = True,
    heuristic_sensitivity: str = "medium",
) -> tuple[ThreatType | None, str]

checker.clear_cache() -> None
```

---

### `ScanEngine` (`sentinel/core/scanner.py`)

`QThread` file scanner honoring `SettingsStore` exclusions, limits, and detection toggles.

```python
engine = ScanEngine(
    scan_type: ScanType,
    custom_path: Optional[str] = None,
    settings: Optional[SettingsStore] = None,
    logger: Optional[ActivityLogger] = None,
    quarantine: Optional[QuarantineManager] = None,
    max_workers: int = 4,
)
# Signals:
#   progress(int, str)
#   threat_found(ThreatItem)
#   finished(ScanReport)
engine.start()
engine.stop()
```

---

### `RealTimeProtection` (`sentinel/core/realtime.py`)

Watchdog-backed real-time monitor (`QObject`).

```python
rt = RealTimeProtection(settings=settings, logger=logger, quarantine=quarantine)
# Signals:
#   threat_detected(ThreatItem)
#   protection_status_changed(bool)
rt.enable() -> bool
rt.disable() -> bool
rt.is_enabled() -> bool
rt.add_watch_path(path: Path) -> bool
rt.scan_file_now(file_path: Path) -> Optional[ThreatItem]
rt.get_statistics() -> dict
```

---

### `ScanScheduler` (`sentinel/core/scheduler.py`)

`QTimer`-based recurring scan manager persisted in `scheduled_scans.json`.

```python
scheduler = ScanScheduler(settings: Optional[SettingsStore] = None)
# Signal: scan_triggered(str, ScanType, str)
scheduler.add_schedule(
    scan_type: ScanType,
    frequency: ScheduleFrequency,
    custom_path: Optional[str] = None,
    scheduled_time: Optional[str] = None,  # "HH:MM"
    day_of_week: Optional[int] = None,
    day_of_month: Optional[int] = None,
) -> str
scheduler.get_all_schedules() -> list[ScheduledScan]
scheduler.get_upcoming_scans(limit: int = 5) -> list[tuple[ScheduledScan, datetime]]
scheduler.enable_schedule(scan_id: str) -> bool
scheduler.disable_schedule(scan_id: str) -> bool
scheduler.remove_schedule(scan_id: str) -> bool
```

---

### `QuarantineManager` (`sentinel/core/quarantine.py`) & `Database` (`sentinel/core/database.py`)

```python
db = Database()
quarantine = QuarantineManager(db)
record = quarantine.quarantine(file_path, threat_type, reason)
quarantine.restore(record.id)
quarantine.delete_permanently(record.id)
quarantine.get_all_records()
quarantine.get_count()
```

Additional `Database` helpers cover firewall rules (`add_firewall_rule`, `get_firewall_rules`, `toggle_firewall_rule`, `delete_firewall_rule`), performance history (`add_performance_record`), scheduled scans, activity logs (`clear_logs`), and SQLite compaction (`vacuum()`).

---

### `ModuleManager` (`sentinel/core/modules.py`)

All six modules (`file_shield`, `web_shield`, `email_guard`, `firewall`, `ransomware_shield`, `behavior_shield`) are unlocked and free for all users and contributors:

```python
modules = ModuleManager(settings)
modules.get_module_state("file_shield") -> bool
modules.set_module_state("file_shield", True)
modules.is_module_premium("firewall")  # Always False (open source)
```

---

## Data Models (`sentinel/core/models.py`)

- `ScanType`: `QUICK`, `FULL`, `CUSTOM`
- `ThreatType`: `TEST`, `KNOWN`, `SUSPICIOUS`, `HEURISTIC`
- `ThreatItem(path, threat_type, reason, severity="medium", action="detected")`
- `ScanReport(scan_type, files_checked, threats_found, duration_seconds, started_at, finished_at, threats)`
- `QuarantineRecord`, `ScanHistoryRecord`, `LogEntry`
