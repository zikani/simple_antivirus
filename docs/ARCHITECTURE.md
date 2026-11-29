# Architecture Documentation

This document outlines the architecture and design patterns behind Sentinel Security Suite.

## Overview

Sentinel is a modular PyQt6 desktop application organized cleanly across three layers:

1. **Presentation Layer (`sentinel/ui/`)** — Framed `MainWindow` with an animated collapsible sidebar, system tray integration, shared custom widgets, and eight functional pages.
2. **Service Layer (`sentinel/core/`)** — Background threads, watchdog listeners, schedulers, SQLite persistence managers, signature matchers, and host resource/network inspectors.
3. **Data Layer (`config/`, `data/`, local SQLite + JSON)** — Auto-seeded SQLite databases (`sentinel.db`, `signatures.db`), `config.json`, and UUID-isolated quarantine vault.

```
┌────────────────────────────────────────────────────────────────────┐
│                        Presentation Layer                          │
│  MainWindow (Framed Window, Animated Sidebar, System Tray)         │
│  Pages: Status • Scans • Quarantine • Firewall • Performance •     │
│         Privacy • Network / VPN • Settings (General & Advanced)    │
│  Widgets: StatusRing • ToggleSwitch • QuickCard • ModuleCard •     │
│           ScheduleScanDialog • LogRow                              │
└────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                          Service Layer                             │
│  ScanEngine (QThread)   RealTimeProtection (watchdog)              │
│  ScanScheduler (QTimer) SignatureChecker (EICAR/Hash/YARA/Heur)    │
│  QuarantineManager      ModuleManager       PerformanceMonitor     │
│  ActivityLogger         SettingsStore                              │
└────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
┌────────────────────────────────────────────────────────────────────┐
│                            Data Layer                              │
│  Database (sentinel.db)     SignatureDatabase (signatures.db)      │
│  Settings JSON (config.json) Quarantine Filesystem (quarantine/)   │
└────────────────────────────────────────────────────────────────────┘
```

---

## 1. Presentation Layer (`sentinel/ui/`)

### `MainWindow` (`sentinel/ui/main_window.py`)
- Uses `Qt.WindowType.Window | Qt.WindowType.CustomizeWindowHint` (avoiding `Qt.WindowType.FramelessWindowHint` while hiding the OS window titlebar) with a multi-resolution `sentinel_<size>.png` application icon and an integrated draggable window control strip (minimize, maximize/restore, close).
- **Animated Sidebar**: Uses a `QParallelAnimationGroup` animating `minimumWidth` and `maximumWidth` smoothly (`220ms`, `InOutCubic`) between `248px` (expanded) and `76px` (collapsed), hiding labels during collapse, rotating the chevron indicator, and centering enlarged nav icons cleanly.
- **System Tray**: `QSystemTrayIcon` supporting Show/Hide, Quick Scan trigger, master Protection ON/OFF toggle synchronized with `ModuleManager` and `RealTimeProtection`, desktop threat notifications, and `minimize_to_tray` close behavior.

### Pages (`sentinel/ui/pages/`)
- **StatusPage**: Protection overview ring, monthly stats, quick-action cards, module toggle grid, live activity log, Alerts dialog, and Help/EICAR dialog.
- **ScansPage**: Quick/Full/Custom scan triggers, scheduled scan summary, live progress & stop control, threat actions table, and scan history table.
- **QuarantinePage**: Isolated file counter, restore-to-origin workflow, and permanent deletion.
- **FirewallPage**: Live host socket table (`psutil.net_connections`), suspicious port matching against `SignatureDatabase`, and custom persistent allow/block rules.
- **PerformancePage**: Visibility-gated 5-second live CPU/RAM/disk health polling (`interval=None`), background `_JunkScanWorker` (`os.scandir`), OS startup item inspection, SQLite `VACUUM`, and live Process & Memory Inspector dialog.
- **PrivacyPage**: Dynamic 0–100 security & privacy posture score with actionable recommendations, local privacy toggles, and background `_TraceScanWorker` cleanup.
- **VPNPage**: Live adapter interface list, active tunnel detection (`tun`/`tap`/`wg`/`utun`/etc.), DNS server lookup, CLI client detection, and `.ovpn` / `.conf` profile inspector.
- **SettingsPage**:
  - **General settings**: `auto_quarantine`, `realtime_on_startup`, `start_minimized`, `minimize_to_tray`, `notifications`.
  - **Advanced settings**: `max_file_size_mb`, `scan_large_files`, `heuristic_sensitivity` (`low`/`medium`/`high`), `yara_enabled`, `behavioral_enabled`, `scan_cache_enabled` + cache clear action, `local_diagnostics`, `excluded_extensions`, and config Export/Import/Reset Defaults.
  - **Excluded folders**, **Virus definitions** reload/verify, and **About**.

---

## 2. Service Layer (`sentinel/core/`)

- **`ScanEngine` (`scanner.py`)**: `QThread` worker walking scan roots (`quick_scan_roots()`, `full_scan_roots()`, or custom path), filtering excluded folders/extensions and size caps, sorting files by priority, scanning via `SignatureChecker`, auto-quarantining non-test threats if configured, and emitting `progress`, `threat_found`, and `finished` signals.
- **`RealTimeProtection` (`realtime.py`)**: `watchdog` `Observer` watching user folders (`Downloads`, `Desktop`, `Documents`, Temp), honoring `excluded_extensions`, `excluded_folders`, `max_file_size_mb`, `yara_enabled`, `behavioral_enabled`, and `heuristic_sensitivity`, with `try/except OSError` protection against transient temp-file races.
- **`ScanScheduler` (`scheduler.py`)**: `QTimer`-driven schedule manager supporting Once, Hourly, Daily, Weekly, and Monthly scans stored in `scheduled_scans.json`.

> **Roadmap Note**: Sentinel targets **Windows 10/11 first** with Linux/macOS secondary support. Upcoming Windows user-mode enhancements (WFP/Firewall COM enforcement, Authenticode PE verification, Windows Service + Named Pipe IPC) and kernel-level EDR drivers (KMDF Minifilter, AMSI, `ObRegisterCallbacks`) are tracked in [`plan.md`](../plan.md).
- **`SignatureChecker` (`signatures.py`)**: Evaluates files in order:
  1. In-memory clean/result cache `(path, size, mtime)` (optional via `scan_cache_enabled`)
  2. EICAR test string (`ThreatType.TEST`)
  3. MD5 & SHA-256 hash lookup (`ThreatType.KNOWN`)
  4. Compiled YARA rule match (`ThreatType.KNOWN`, gated by `yara_enabled`)
  5. Behavioral filename pattern match (`ThreatType.SUSPICIOUS`, gated by `behavioral_enabled`)
  6. Suspicious & double extension matching (`ThreatType.SUSPICIOUS`)
  7. Heuristic folder + small-executable threshold (`ThreatType.HEURISTIC`, scaled by `heuristic_sensitivity`)
- **`SignatureDatabase` (`signature_db.py`)**: SQLite database auto-seeded from `data/signatures.json` on first run, storing hashes, extensions, heuristic rules, behavioral rules, and compiling YARA rules via `yara.compile(sources=...)`.
- **`QuarantineManager` (`quarantine.py`)**: Moves files safely into `quarantine/` under UUID filenames with SQLite metadata tracking for restore or permanent removal.
- **`SettingsStore` (`settings.py`)**: Persists General, Advanced, exclusion, and module settings to `config.json`, merging new defaults from `config/default_config.json` automatically and supporting `reset_defaults()`, `export_to()`, and `import_from()`.
- **`PerformanceMonitor` (`performance.py`)**: Reads cross-platform telemetry (`psutil`), inspects cleanable user caches/temp folders, and reads startup entries.

---

## 3. Threading & Concurrency

- **Main Qt Thread**: All widget creation, layout animations, dialogs, and tray menus.
- **Scan Thread (`ScanEngine`)**: Opens its own thread-local `Database` and `SignatureDatabase` SQLite connections inside `run()`, communicating back strictly via `Qt.ConnectionType.QueuedConnection` signals.
- **Watchdog Thread (`RealTimeProtection`)**: Serializes event scans under `threading.Lock` and emits `threat_detected` onto the main thread via `Qt.ConnectionType.QueuedConnection`.
- **ActivityLogger**: Dispatches new log entries to UI listeners via Qt signals (`log_received`) to remain thread-safe across background threads.
