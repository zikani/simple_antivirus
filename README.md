# Sentinel Security Suite

<div align="center">

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![PyQt6](https://img.shields.io/badge/PyQt6-6.8%2B-green)
![License](https://img.shields.io/badge/License-GPL--3.0-emerald)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

**A Windows-first, cross-platform open-source PyQt6 desktop security suite with real-time file monitoring, YARA & hash detection, quarantine management, firewall/network inspection, performance optimization, and scheduled scanning.**

[Installation](#-installation) • [Documentation](#-documentation) • [Features](#-features) • [Roadmap](plan.md) • [Contributing](#-contributing)

</div>

---

## Features

- **Open Source & Fully Unlocked** — No accounts, login gates, telemetry paywalls, or locked tiers; all security modules and tools are free for users and contributors.
- **Multi-Engine Threat Detection** — Combines EICAR verification, MD5/SHA-256 hash matching, compiled YARA rules (`yara-python`), behavioral name/port matching, suspicious/double extensions, and configurable heuristic sensitivity.
- **Real-Time File System Shield** — Watches Downloads, Desktop, Documents, and system temporary directories via `watchdog`, respecting folder/extension exclusions and file size limits.
- **On-Demand & Scheduled Scans** — Quick, Full, and Custom folder scans in background `QThread` workers plus daily/weekly/monthly scheduled scans via `ScanScheduler`.
- **Quarantine Vault** — Safely isolates detected threats with UUID filenames in local storage with one-click Restore and Permanent Delete actions.
- **Firewall & Network Inspector** — Inspects live host sockets (`psutil.net_connections`), flags suspicious ports from `SignatureDatabase`, and persists custom monitoring rules.
- **Performance & Privacy Tools** — Live CPU/memory/disk health monitoring, junk/cache scanner & cleaner, startup program manager, database compaction, and local privacy posture scoring.
- **Network / VPN Inspector** — Detects active tunnel adapters (`tun`, `tap`, `wg`, `utun`, etc.), DNS resolvers, interface counters, and inspects `.ovpn` / WireGuard `.conf` profiles.
- **General & Advanced Settings** — Complete configuration UI with startup/tray behavior, scan size caps, heuristic sensitivity, YARA/behavioral toggles, scan cache clearing, excluded folders/extensions, and JSON config import/export/reset.

---

## Pages

- **Status** — Main protection dashboard with `StatusRing`, quick-access summary cards, protection module toggles, monthly counters, live activity log, and alerts/help dialogs.
- **Scans** — Quick, Full, and Custom scan launchers, schedule summary/configuration dialog, real-time progress bar, results table with quarantine/delete controls, and scan history.
- **Quarantine** — View isolated items, restore false positives to their original path, or permanently remove quarantined files.
- **Firewall** — Inspect live network sockets, match against custom allow/block rules and suspicious port signatures.
- **Performance** — Real-time CPU/RAM/disk telemetry, temp/browser/app cache cleaner, startup program inspection, SQLite `VACUUM`, and live Process & Memory Inspector.
- **Privacy** — Dynamic 0–100 local privacy & hardening posture score with recommendations, privacy toggles, and secure local trace cleanup.
- **Network / VPN** — Live interface table, tunnel status detection, DNS check, installed VPN CLI detection, and profile parser.
- **Settings** — Divided into **General settings**, **Advanced settings**, **Excluded folders**, **Virus definitions**, and **About / EICAR test reference**.

---

## Installation

### Prerequisites

- Python 3.11 or higher
- Windows 10/11, Linux (X11/Wayland or headless Xvfb), or macOS

### Quick Start

```bash
# Clone the repository
git clone https://github.com/zikani/simple_antivirus.git
cd sentinel-antivirus

# Install dependencies
pip install -r requirements.txt

# Generate icon PNGs and sentinel.ico (required once after cloning)
python asset_generator.py

# Run the desktop application
python main.py
```

For Windows-specific setup, Linux runtime libraries, and headless container display (`Xvfb` + `noVNC`), see the [Installation Guide](docs/INSTALLATION.md).

---

## Documentation

- **[Production Roadmap](plan.md)** — Windows-first implementation progress, Phase 1–5 roadmap, and kernel/EDR architecture plan
- **[Installation Guide](docs/INSTALLATION.md)** — Windows-first & Linux/macOS setup, icon generation, and troubleshooting
- **[Architecture Documentation](docs/ARCHITECTURE.md)** — Layer design, threading, and data flow
- **[API Documentation](docs/API.md)** — Public core services, models, and extension points
- **[Contributing Guide](docs/CONTRIBUTING.md)** — Development setup, CI/CD pipelines, testing, and PR workflow

---

## Project Structure

```
sentinel/
├── main.py                        # Desktop entry point
├── requirements.txt               # Python runtime dependencies
├── README.md
├── assets/                        # Generated PNG icons & loader (icons_loader.py, icons/)
├── config/
│   └── default_config.json        # Default General, Advanced, and module settings
├── data/
│   └── signatures.json            # Initial hashes, YARA rules, behavioral & heuristic signatures
├── docs/
│   ├── INSTALLATION.md
│   ├── ARCHITECTURE.md
│   ├── API.md
│   └── CONTRIBUTING.md
├── sentinel/
│   ├── app.py                     # QApplication bootstrap, app icon, headless display support
│   ├── core/
│   │   ├── constants.py           # Palette, typography, module definitions, EICAR test string
│   │   ├── database.py            # Thread-safe SQLite storage (logs, history, quarantine, rules, schedules)
│   │   ├── logger.py              # ActivityLogger with live UI callback dispatch
│   │   ├── models.py              # Dataclasses & enums (ThreatItem, ScanReport, ThreatType, etc.)
│   │   ├── modules.py             # Protection module state manager
│   │   ├── performance.py         # Real CPU/RAM/disk telemetry, junk cleanup, startup manager
│   │   ├── quarantine.py          # UUID quarantine isolation, restore & permanent delete
│   │   ├── realtime.py            # Watchdog-based RealTimeProtection monitor
│   │   ├── scanner.py             # QThread-based ScanEngine
│   │   ├── scheduler.py           # QTimer-based ScanScheduler
│   │   ├── settings.py            # SettingsStore with General/Advanced settings & import/export
│   │   ├── signature_db.py        # SQLite SignatureDatabase seeded from data/signatures.json
│   │   └── signatures.py          # SignatureChecker (EICAR, MD5/SHA-256, YARA, heuristics, cache)
│   ├── ui/
│   │   ├── main_window.py         # MainWindow with animated collapsible sidebar & system tray
│   │   ├── styles.py              # Global PyQt6 QSS theme
│   │   ├── widgets/
│   │   │   ├── common.py          # QuickCard, ModuleCard, LogRow, icon badge helpers
│   │   │   ├── schedule_dialog.py # Recurring scan schedule manager dialog
│   │   │   ├── status_ring.py     # Animated circular protection status ring
│   │   │   └── toggle_switch.py   # Custom pill toggle switch
│   │   └── pages/
│   │       ├── status_page.py
│   │       ├── scans_page.py
│   │       ├── quarantine_page.py
│   │       ├── firewall_page.py
│   │       ├── performance_page.py
│   │       ├── privacy_page.py
│   │       ├── vpn_page.py
│   │       └── settings_page.py
│   └── utils/
│       ├── headless_display.py    # Optional Xvfb/Openbox/x11vnc/noVNC helper for headless Linux
│       └── paths.py               # Cross-platform data, config, quarantine, and scan root paths
└── tests/                         # Pytest suite (core & UI)
```

---

## Detection Rules

Sentinel runs files through the following detection pipeline in `SignatureChecker`:

1. **EICAR Standard Test String** — Safely verifies end-to-end scan, UI reporting, and logging.
2. **Hash Blacklist & Known Malware Hashes** — Computes MD5 and SHA-256 digests against SQLite-backed signature tables.
3. **YARA Rules** — Compiles and runs YARA rules stored in `SignatureDatabase` (configurable in Advanced Settings).
4. **Behavioral Signatures** — Checks suspicious process/file name patterns and flags suspicious network ports on the Firewall page.
5. **Suspicious & Double Extensions** — Flags dangerous scripts/executables and masqueraded double extensions (e.g. `.pdf.exe`).
6. **Heuristic Analysis** — Identifies unusually small executables in high-risk folders (`Downloads`, `Desktop`, `Temp`) according to the chosen `Low` / `Medium` / `High` sensitivity threshold.

---

## EICAR Test File

To verify Sentinel's detection capabilities:

1. Create a text file (e.g., `eicar_test.txt`) containing:
   ```
   X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
   ```
2. Save it in `Downloads` or run a Custom Scan on its folder.
3. Sentinel detects it as `TestThreat` (`EICAR test string detected`) without auto-deleting or modifying the harmless test file.

---

## Data Storage

- **Windows**: `%APPDATA%\Sentinel\` (`config.json`, `sentinel.db`, `signatures.db`, `quarantine\`)
- **Linux / macOS**: `~/Sentinel/` (`config.json`, `sentinel.db`, `signatures.db`, `quarantine/`)

---

## Testing & CI/CD

Run the full automated pytest suite (66 active unit/UI tests):

```bash
QT_QPA_PLATFORM=offscreen pytest -v
```

GitHub Actions workflows in `.github/workflows/ci.yml` and `.github/workflows/release.yml` continuously run bytecode compilation, `ruff` syntax checks, `bandit` security scans, `pytest` across **Windows (`windows-latest`)** and **Linux (`ubuntu-latest`)** on Python 3.11 & 3.12, and PyInstaller binary packaging.

---

## Contributing & License

Contributions are welcome under **GPL-3.0**. See [CONTRIBUTING.md](docs/CONTRIBUTING.md) to get started.

> **Disclaimer**: Sentinel is an open-source educational and security-tooling project intended for learning, experimentation, and local host inspection rather than replacing kernel-level commercial endpoint protection.
