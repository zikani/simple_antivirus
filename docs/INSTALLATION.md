# Installation Guide

This guide covers installing Sentinel Security Suite from published binaries or source, with primary support for **Windows 10/11** and secondary support for **Linux** and **macOS**.

## System Requirements

- **Operating System**: Windows 10/11 (primary), modern Linux (Ubuntu/Debian/Fedora/Arch), or macOS 12+
- **Python**: Python 3.11+ for source runs
- **Memory**: 2 GB RAM minimum; 4 GB+ recommended
- **Disk**: ~150 MB for dependencies plus space for databases, cache, logs, and quarantine
- **Windows native features**: administrator rights for service/minifilter installation; a WDK-built driver for production minifilter deployment

---

## 1. Published Binaries

Direct links resolve to the latest published GitHub release assets. Asset names are stable across releases.

| Platform | Asset | Direct Download |
| --- | --- | --- |
| Windows x64 | `Sentinel-windows-x64.exe` | [Download](https://github.com/zikani/simple_antivirus/releases/latest/download/Sentinel-windows-x64.exe) |
| Windows portable | `Sentinel-windows-x64-portable.zip` | [Download](https://github.com/zikani/simple_antivirus/releases/latest/download/Sentinel-windows-x64-portable.zip) |
| Linux x64 | `Sentinel-linux-x64.tar.gz` | [Download](https://github.com/zikani/simple_antivirus/releases/latest/download/Sentinel-linux-x64.tar.gz) |
| Checksums | `SHA256SUMS.txt` | [Download](https://github.com/zikani/simple_antivirus/releases/latest/download/SHA256SUMS.txt) |

Verify downloads before running them:

```bash
sha256sum -c SHA256SUMS.txt                 # Linux/macOS
certutil -hashfile Sentinel-windows-x64.exe SHA256   # Windows
```

> The source tree is application version `1.3.3` with bundled definitions DB `1.3.4` (`60,000` verified SHA-256 definitions, `515` YARA rules); published binaries may be from an earlier tag until a newer GitHub release is published. Versioned installer names such as `SentinelAV-Setup-<version>-x64.exe` can also appear on the release page.

---

## 2. Run From Source

### Clone

```bash
git clone https://github.com/zikani/simple_antivirus.git
cd simple_antivirus
```

### Virtual environment

**Windows:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Dependencies

```bash
pip install -r requirements.txt
python asset_generator.py
```

`requirements.txt` includes:

- `PyQt6>=6.8.0` — desktop GUI
- `yara-python>=4.5.1` — YARA detection
- `watchdog>=6.0.0` — filesystem event monitoring
- `cryptography>=44.0.0` — signed update/quarantine crypto
- `requests>=2.32.3`, `python-dotenv>=1.1.0`, `psutil>=7.0.0`, `Pillow>=13.0.0`, `setuptools>=78.0.0`
- `python-magic>=0.4.27` — file-type identification
- `pywin32>=308` and `python-magic-bin>=0.4.14` — Windows-only dependencies

**Linux note:** install `libmagic1` and Qt XCB runtime libraries for desktop/source runs:

```bash
sudo apt-get update
sudo apt-get install -y libmagic1 libgl1 libegl1 libfontconfig1 libglib2.0-0 \
  libxkbcommon-x11-0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 \
  libxcb-render-util0 libxcb-xinerama0 libxcb-cursor0 libdbus-1-3
```

### Launch

```bash
python main.py                  # PyQt6 desktop app
python -m sentinel.cli --help   # headless CLI
python -m sentinel.service      # local REST service on 127.0.0.1:8765
```

For tests without an X server:

```bash
QT_QPA_PLATFORM=offscreen pytest -v
```

For headless Linux containers, `sentinel/utils/headless_display.py` can start Xvfb/noVNC when `PORT` is set and the required tools are installed.

---

## 3. CLI Workflows

```bash
python -m sentinel.cli version
python -m sentinel.cli status
python -m sentinel.cli scan /path/to/target --json
python -m sentinel.cli update
python -m sentinel.cli usb status
python -m sentinel.cli tamper verify
python -m sentinel.cli windows status
python -m sentinel.cli windows capabilities
python -m sentinel.cli protection health
python -m sentinel.cli kernel status
```

Exit codes: `0` clean/success, `1` threat found, `2` incomplete/cancelled, `3` error.

---

## 4. Local Service

```bash
python -m sentinel.service --host 127.0.0.1 --port 8765
```

The service binds loopback by default, starts USB monitoring, and exposes authenticated `/api/v1/*` endpoints (see [API.md](API.md#5-local-rest-service--sentinelservice)). `GET /api/v1/health` is unauthenticated; other endpoints require a bearer token.

---

## 5. Windows Installer & Service Setup

Published Windows assets include a portable bundle and an installer. The release workflow produces:

- `Sentinel-windows-x64.exe` — stable Windows download asset (installer/executable depending on release)
- `Sentinel-windows-x64-portable.zip` — portable GUI/CLI/service bundle
- `SentinelAV-Setup-<version>-x64.exe` — versioned Inno Setup installer when produced
- `SHA256SUMS.txt` and optional per-file `.sha256` manifests

The Inno installer (`packaging/installer/sentinel_setup.iss`) can install:

- `Sentinel.exe` desktop app
- `sentinel-cli.exe` headless scanner
- `sentinel-service.exe` local API daemon
- docs/config/data assets
- optional PATH, Start Menu/Desktop shortcuts, startup entry, Explorer "Scan with Sentinel", and Windows Security Center registration

It includes an uninstall wizard that stops Sentinel processes, removes shell/PATH integrations, and preserves `%APPDATA%\Sentinel\quarantine` unless permanent deletion is explicitly confirmed.

For native service/minifilter management from source:

```bash
python -m sentinel.cli kernel status
python -m sentinel.cli kernel install --service-bin C:\Path\To\SentinelService.exe
python -m sentinel.cli kernel load-driver
```

Native operations require elevation and Windows binaries built from `native/`.

---

## 6. Data Locations

Sentinel stores runtime state locally:

- **Windows**: `%APPDATA%\Sentinel\`
- **Linux / macOS**: `~/Sentinel/`

Typical files/directories:

| Path | Purpose |
| --- | --- |
| `config.json` | User settings, exclusions, module toggles, update preferences. |
| `sentinel.db` | Desktop activity/scan/quarantine/settings database. |
| `signatures.db` | Legacy compatibility signature DB synced with the engine store. |
| `core_definitions.db` | Authoritative engine definition store. |
| `scan_cache.db` | Shared scan cache. |
| `realtime_recovery.db` | Persistent real-time recovery queue state. |
| `definitions_lkg/` | Last-known-good definition backups. |
| `quarantine/` | Encrypted recoverable quarantine vault. |
| `tamper_lock.json` | Tamper-protection lock state. |

Bundled resources remain under `data/`, `config/`, and `assets/` in the source or packaged resource root.

---

## 7. Building From Source

### Build requirements

```bash
pip install -r requirements.txt -r packaging/requirements-build.txt
python asset_generator.py
```

On Windows, install Inno Setup 6 for installer builds:

```powershell
choco install innosetup -y
```

### Nuitka binaries

```bash
# Windows/Linux source builds stage GUI + CLI + service binaries
python scripts/build_nuitka.py --targets all --mode auto --stage-dir dist/installer_staging
```

### Windows installer

```bash
python scripts/build_installer.py
```

The installer script stages Nuitka output, generates `SentinelAV-Setup-<version>-x64.exe`, and writes checksum manifests under `dist/installer/`.

### Release assets

GitHub releases are produced by `.github/workflows/release.yml`. Stable asset names used by README direct links are:

- `Sentinel-windows-x64.exe`
- `Sentinel-windows-x64-portable.zip`
- `Sentinel-linux-x64.tar.gz`
- `SHA256SUMS.txt`

---

## 8. Troubleshooting

- **Missing `yara` or `libmagic` on Linux**: reinstall `yara-python` in the active environment and install `libmagic1`.
- **Qt/X11 errors on Linux**: install the XCB/GL/fontconfig packages listed above or run tests with `QT_QPA_PLATFORM=offscreen`.
- **Permission errors during full scans**: protected OS paths are skipped gracefully; use appropriate privileges only when intentionally auditing privileged directories.
- **Reset local state**: close Sentinel, then remove the relevant files under `%APPDATA%\Sentinel` or `~/Sentinel`. `core_definitions.db` and `signatures.db` regenerate/sync from the bundled baseline on next launch; `quarantine/` contains recoverable isolated files.
- **Native service/driver unavailable**: user-mode scanning, CLI, desktop, service API, USB monitoring, and quarantine still work; kernel/minifilter features require built Windows binaries and elevation.
