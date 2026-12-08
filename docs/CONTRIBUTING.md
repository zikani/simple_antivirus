# Contributing Guide

Thank you for contributing to Sentinel Security Suite! Sentinel is open source under GPL-3.0, with core protection features unlocked and no telemetry/paywall.

## Prerequisites

- Python 3.11+
- Git
- PyQt6 for desktop work
- `pytest` for tests
- Windows WDK/SDK only when working on `native/` driver/service binaries
- Nuitka + Inno Setup 6 only when working on packaged release builds

## Development Setup

```bash
git clone https://github.com/zikani/simple_antivirus.git
cd simple_antivirus

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1

pip install -r requirements.txt
pip install pytest
python asset_generator.py
```

Launch locally:

```bash
python main.py                    # desktop app
python -m sentinel.cli --help     # headless CLI
python -m sentinel.service        # local API service
```

## Running Tests

`tests/conftest.py` isolates `APPDATA`/`HOME` into temporary directories so tests do not modify personal Sentinel state.

```bash
# Generate icon assets before UI tests
QT_QPA_PLATFORM=offscreen python asset_generator.py

# Full test suite
QT_QPA_PLATFORM=offscreen pytest -v

# Compile check
python -m compileall -q main.py sentinel/ tests/
```

Useful focused suites include `tests/scanning/`, `tests/intelligence/`, `tests/response/`, `tests/security/`, `tests/windows/`, `tests/integration/`, and packaging/protocol tests under `tests/`.

## Project Layout

```text
.
├── main.py                     # Desktop entry point
├── sentinel/
│   ├── app.py                  # QApplication bootstrap
│   ├── cli/                    # Headless CLI (`python -m sentinel.cli`)
│   ├── core/                   # Qt adapters, settings, scheduler, DB, compatibility views
│   ├── engine/                 # Authoritative scanning/protection engine
│   │   ├── api.py              # SentinelEngine public API
│   │   ├── orchestrator.py     # Scan pipeline
│   │   ├── models.py           # Requests/results/evidence/contracts
│   │   ├── verdict.py          # Versioned verdict policy
│   │   ├── config.py           # Engine config and safety ceilings
│   │   ├── detection/          # Detector modules
│   │   ├── scanning/           # Traversal, archives, cache, workers, USB
│   │   ├── behavioral/         # Runtime behavior telemetry
│   │   ├── intelligence/       # Definitions, signed updates, provenance
│   │   ├── integrations/       # Windows service/events/security-center bridges
│   │   └── response/           # Quarantine, tamper, audit, recovery
│   ├── service/                # Local REST service (`python -m sentinel.service`)
│   ├── ui/                     # PyQt6 pages/widgets
│   └── utils/                  # Paths, headless display helpers
├── native/                     # Windows service host + minifilter WDK source
├── protocol/                   # IPC/protocol schemas
├── config/                     # Default configuration
├── data/                       # Baseline signatures.json definition package
├── assets/                     # Generated icons/resources
├── docs/                       # User/developer documentation
├── packaging/                  # Inno Setup, Nuitka/build requirements, SBOM
├── scripts/                    # Build/migration/benchmark utilities
└── tests/                      # Unit/integration/security/packaging tests
```

## Architecture Rules

- `sentinel/engine/` must not import PyQt6 or `sentinel/ui/`.
- Keep complex parsing, YARA, heuristics, and policy in user mode.
- Bound untrusted file/archive work by size, depth, entries, expanded bytes, compression ratio, time, memory, and cancellation.
- Incomplete/unsupported/failed inspection must remain visible; never silently report clean.
- `sentinel/core/` is an adapter/compatibility layer, not a second authoritative engine.
- Preserve verified quarantine restore and signed definition-update semantics.

## Common Contributor Workflows

### Add a setting

1. Add the default in `config/default_config.json`.
2. Add typed accessors in `sentinel/core/settings.py`.
3. Wire behavior into the relevant engine/core/service component.
4. Update `sentinel/ui/pages/settings_page.py` if user-visible.
5. Add persistence/effect tests.

### Add detection logic

1. Prefer a detector under `sentinel/engine/detection/` implementing `Detector`/`BaseDetector`.
2. Return structured `DetectionEvidence` with stable detector ID/version, category, strength, and provenance.
3. Register it in `SentinelEngine` defaults only if it should be always-on; otherwise expose opt-in configuration.
4. Ensure exceptions/timeouts cannot become clean verdicts.
5. Add focused tests under `tests/scanning/` or `tests/detection/` as appropriate.

### Add/update definitions

- Baseline package: `data/signatures.json` (`schema_version` + `version`).
- Runtime authoritative store: `core_definitions.db` via `DefinitionStore`.
- Updates must go through signed manifest/package verification; do not bypass `DefinitionUpdater`.
- Keep `signatures.db` compatibility paths synchronized intentionally.

### Add icons/assets

- Edit `asset_generator.py`, then run `python asset_generator.py`.
- Use `assets/icons_loader.py` / `sentinel/ui/widgets/common.py` helpers in UI code.

### Windows native work

- Driver/service source lives in `native/`; protocol contracts live in `protocol/` and `sentinel/engine/integrations/`.
- Do not move parsing/YARA/complex policy into Ring 0.
- Update `docs/kernel/` when changing driver/service/protocol behavior.

## Coding Guidelines

- Follow PEP 8, use type annotations/docstrings, and keep functions focused.
- Use parameterized SQLite queries.
- Keep long-running scans/file I/O off the Qt main thread.
- Design Windows-first with clean Linux/macOS fallbacks.
- No telemetry, paywalls, fake metrics, or hardcoded stubs.

## CI/CD & PR Checklist

CI runs lint/security, native service/protocol checks, WDK driver build checks, tests, and package smoke builds (`.github/workflows/ci.yml`). Releases are built by `.github/workflows/release.yml` on `v*.*.*` tags.

- [ ] `python -m compileall -q main.py sentinel/ tests/` passes
- [ ] `ruff check main.py sentinel/ --select E9,F63,F7,F82` passes
- [ ] `bandit -r sentinel/ -ll -q` passes
- [ ] `QT_QPA_PLATFORM=offscreen pytest -v` passes
- [ ] Public API/settings/architecture changes update `README.md`, `docs/ARCHITECTURE.md`, `docs/API.md`, and `docs/INSTALLATION.md`
- [ ] Release asset naming changes update README links, release workflow, and packaging tests together
