# Installation Guide

This guide covers installing and running Sentinel Security Suite, prioritizing **Windows 10/11** with secondary support for **Linux** and **macOS**.

## System Requirements

- **Operating System**: Windows 10/11 (Primary), modern Linux (Ubuntu/Debian/Fedora/Arch), or macOS 12+
- **Python**: Python 3.11 or higher
- **Memory**: Minimum 2 GB RAM (4 GB+ recommended)
- **Disk Space**: 150 MB for dependencies, plus space for local quarantine and SQLite databases

## Installation Steps

### 1. Clone the Repository

```bash
git clone https://github.com/zikani/simple_antivirus.git
cd sentinel-antivirus
```

### 2. Create a Virtual Environment (Recommended)

**Windows (PowerShell / CMD):**
```bash
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

Core runtime dependencies installed from `requirements.txt`:
- `PyQt6>=6.8.0` — Desktop GUI framework
- `yara-python>=4.5.1` — Pattern-based YARA rule engine
- `watchdog>=6.0.0` — Cross-platform file system event monitoring
- `psutil>=7.0.0` — Live CPU, RAM, disk, process, socket, and interface inspection
- `cryptography>=44.0.0`, `Pillow>=13.0.0`, `requests>=2.32.3`, `python-magic>=0.4.27`, `python-dotenv>=1.1.0`
- `pywin32>=308` / `python-magic-bin>=0.4.14` (automatically installed on Windows only)

> **Linux note (`python-magic` & Qt XCB)**: On Debian/Ubuntu, ensure `libmagic1`, `PyQt6.QtSvg`, and Qt XCB runtime libraries are available:
> ```bash
> sudo apt-get install -y libmagic1 libgl1 libegl1 python3-pyqt6.qtsvg libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-xinerama0
> ```

### 4. Generate Icon Assets

Icon rasters (`assets/png/`) and the Windows `.ico` bundle (`assets/icons/sentinel.ico`) are generated from vector templates at setup time:

```bash
python asset_generator.py
```

### 5. Launch Sentinel

```bash
python main.py
```

The Sentinel desktop window will open with custom dark window controls (`Qt.WindowType.Window | Qt.WindowType.CustomizeWindowHint`) and the **Status** dashboard.

### Headless / Container Display (Optional Linux Mode)

When running inside a headless Linux container without an existing `DISPLAY`:
- If `Xvfb`, `openbox`, `x11vnc`, and `websockify` are installed and `PORT` (e.g. `PORT=3000`) is set, `sentinel/utils/headless_display.py` starts a virtual X11 display and streams the desktop window via noVNC.
- For automated tests without any X server, run Qt in offscreen mode:
  ```bash
  QT_QPA_PLATFORM=offscreen pytest -v
  ```

## Data Locations

Sentinel stores all user state locally in a single folder:

- **Windows**: `%APPDATA%\Sentinel\`
- **Linux / macOS**: `~/Sentinel/`

Files created inside this directory:
- `config.json` — General settings, Advanced settings, exclusions, and protection module toggles
- `sentinel.db` — SQLite activity logs, scan history, quarantine records, firewall monitoring rules, scheduled scans, and telemetry stats
- `signatures.db` — SQLite virus definitions (auto-seeded from `data/signatures.json`)
- `quarantine/` — Isolated threat payloads stored safely under UUID filenames

You can export, import, or factory-reset your configuration at any time under **Settings → Advanced settings**.

## Running Tests

```bash
pip install pytest
QT_QPA_PLATFORM=offscreen pytest -v
```

## Building Standalone Binaries & Windows Installer (Nuitka + Inno Setup)

### 1. Install Build Tooling

```bash
pip install -r requirements.txt -r packaging/requirements-build.txt
python asset_generator.py
```

On Windows, install [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`choco install innosetup -y`) to compile the installer and uninstall wizard.

### 2. Compile Native Executables with Nuitka

```bash
# Build GUI (standalone), CLI (onefile), and local API service (onefile) into dist/installer_staging
python scripts/build_nuitka.py --targets all --mode auto --stage-dir dist/installer_staging
```

### 3. Build Windows Setup & Uninstall Wizard (`SentinelAV-Setup-<version>-x64.exe`)

```bash
python scripts/build_installer.py
```

The installer packages:
- **Sentinel Desktop (`Sentinel.exe`)**, **Headless CLI (`sentinel-cli.exe`)**, and **Local API Daemon (`sentinel-service.exe`)**
- Optional **PATH registration**, **Start Menu / Desktop shortcuts**, **Windows startup**, and Explorer **"Scan with Sentinel"** context menu integration
- Interactive **Uninstall Wizard** (`packaging/installer/sentinel_setup.iss`) that cleanly stops active Sentinel processes, removes PATH/shell integrations, and preserves `%APPDATA%\Sentinel\quarantine` by default unless you explicitly confirm permanent deletion.

## Troubleshooting

- **Missing `yara` or `libmagic` on Linux**: Reinstall `yara-python` inside your active virtual environment and ensure `libmagic1` is installed via your OS package manager.
- **Database Reset**: Close Sentinel completely and remove `sentinel.db` or `signatures.db` from the Sentinel data directory; both schemas and default definitions automatically regenerate on the next launch.
- **Permission Errors During Full Scans**: System-protected OS paths are skipped gracefully without interrupting scans; run with appropriate permissions only when auditing privileged system directories.
