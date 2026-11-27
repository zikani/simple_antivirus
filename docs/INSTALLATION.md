# Installation Guide

This guide covers installing and running Sentinel Security Suite across **Windows**, **Linux**, and **macOS**.

## System Requirements

- **Operating System**: Windows 10/11, modern Linux (Ubuntu/Debian/Fedora/Arch), or macOS 12+
- **Python**: Python 3.9 or higher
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
- `PyQt5>=5.15.0` — Desktop GUI framework
- `yara-python>=4.3.0` — Pattern-based YARA rule engine
- `watchdog>=2.1.6` — Cross-platform file system event monitoring
- `psutil>=5.9.0` — Live CPU, RAM, disk, process, socket, and interface inspection
- `cryptography>=41.0.1`, `Pillow>=9.0.0`, `requests>=2.31.0`, `python-magic>=0.4.27`, `python-dotenv>=1.0.0`
- `pywin32` / `python-magic-bin` (automatically installed on Windows only)

> **Linux note (`python-magic`)**: On Debian/Ubuntu, ensure `libmagic1` and Qt XCB runtime libraries are available:
> ```bash
> sudo apt-get install -y libmagic1 libgl1 libxkbcommon-x11-0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-xinerama0
> ```

### 4. Launch Sentinel

```bash
python main.py
```

The Sentinel desktop window will open cleanly framed with the **Status** dashboard.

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
QT_QPA_PLATFORM=offscreen pytest -v tests/test_scan_engine.py tests/test_signature_checker.py tests/test_signature_db.py tests/test_realtime.py tests/test_scheduler.py
```

## Troubleshooting

- **Missing `yara` or `libmagic` on Linux**: Reinstall `yara-python` inside your active virtual environment and ensure `libmagic1` is installed via your OS package manager.
- **Database Reset**: Close Sentinel completely and remove `sentinel.db` or `signatures.db` from the Sentinel data directory; both schemas and default definitions automatically regenerate on the next launch.
- **Permission Errors During Full Scans**: System-protected OS paths are skipped gracefully without interrupting scans; run with appropriate permissions only when auditing privileged system directories.
