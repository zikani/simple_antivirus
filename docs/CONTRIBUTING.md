# Contributing Guide

Thank you for contributing to Sentinel Security Suite! Sentinel is completely open source (GPL-3.0) with all modules unlocked so contributors can build, inspect, and extend every feature directly.

## Prerequisites

- Python 3.11 or higher
- Git
- Familiarity with PyQt6 and `pytest`

## Development Setup

```bash
git clone https://github.com/zikani/simple_antivirus.git
cd sentinel-antivirus

python3 -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

pip install -r requirements.txt
pip install pytest
```

Launch the desktop app locally:

```bash
python main.py
```

## Running Tests

`tests/conftest.py` automatically isolates `APPDATA` / `HOME` paths in temporary directories so running `pytest` never modifies your personal Sentinel configuration or database.

```bash
# Generate PNG icon rasters & sentinel.ico before running app/UI tests
QT_QPA_PLATFORM=offscreen python asset_generator.py

# Run full pytest suite (headless-safe)
QT_QPA_PLATFORM=offscreen pytest -v

# Syntax / compile check
python -m compileall -q main.py sentinel/ tests/
```

## Project Layout

```
sentinel/
├── main.py                      # Application launcher
├── config/default_config.json   # Default General, Advanced, and module settings
├── data/signatures.json         # Initial threat signatures & YARA rules
├── assets/                      # Multi-size icons & icons_loader.py
├── sentinel/
│   ├── app.py                   # QApplication setup & window display
│   ├── core/                    # Scanner, real-time monitor, scheduler, DB, settings
│   ├── ui/
│   │   ├── main_window.py       # Framed QMainWindow, animated sidebar, system tray
│   │   ├── styles.py            # Global QSS stylesheet
│   │   ├── widgets/             # Reusable custom widgets
│   │   └── pages/               # Status, Scans, Quarantine, Firewall, Performance, Privacy, VPN, Settings
│   └── utils/                   # Paths & headless X11 helper
└── tests/                       # Core and UI pytest suites
```

## Common Contributor Workflows

### Adding a New Setting (General or Advanced)
1. Add the default key/value in `config/default_config.json`.
2. Add a typed property + setter in `sentinel/core/settings.py`.
3. Wire the behavior into `ScanEngine`, `RealTimeProtection`, `SignatureChecker`, or `MainWindow`.
4. Add a control to `_build_general_settings()` or `_build_advanced_settings()` and sync it in `refresh_data()` inside `sentinel/ui/pages/settings_page.py`.
5. Add unit tests verifying persistence and runtime effect.

### Adding a New Detection Rule or YARA Rule
1. Add rules to `data/signatures.json` or insert them dynamically via `SignatureDatabase`.
2. Add or extend classification checks in `sentinel/core/signatures.py`.
3. Verify with `pytest tests/test_signature_checker.py tests/test_signature_db.py`.

### Adding Icons
- Edit templates in `asset_generator.py` and regenerate PNG sizes (`16` through `256`) and `assets/icons/sentinel.ico` by running `python asset_generator.py`.
- Use `get_icon` / `get_pixmap` from `assets/icons_loader.py` or `make_icon_label` from `sentinel/ui/widgets/common.py`.

## Coding Guidelines

- Follow PEP 8 with clear docstrings and type annotations.
- Design features **Windows-first** while maintaining clean cross-platform fallbacks for Linux/macOS (`sentinel/utils/paths.py`, `winreg` + XDG fallbacks).
- Keep long-running scans and file I/O off the Qt main thread (`QThread` + `Qt.ConnectionType.QueuedConnection`).
- Always use parameterized SQLite queries in `Database` and `SignatureDatabase`.
- Keep all security features free and un-gated — no login flows, paywalls, or telemetry collection.

## CI/CD & Pull Request Checklist

Every PR triggers `.github/workflows/ci.yml` (`compileall`, `ruff`, `bandit`, `pytest` on Windows + Ubuntu for Python 3.11 & 3.12, and PyInstaller build checks):

- [ ] Code compiles cleanly (`python -m compileall -q main.py sentinel/ tests/`)
- [ ] Static checks pass (`ruff check main.py sentinel/ --select E9,F63,F7,F82` and `bandit -r sentinel/ -ll -q`)
- [ ] Full test suite passes (`QT_QPA_PLATFORM=offscreen pytest -v`)
- [ ] No fake/mock metrics or hardcoded stubs introduced
- [ ] `README.md`, `plan.md`, and `docs/` updated if public APIs, settings, or milestones changed
