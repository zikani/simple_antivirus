# Sentinel Security Suite

<div align="center">

[![Sentinel CI](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml/badge.svg)](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml)
[![Sentinel Release](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml/badge.svg)](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml)
[![Downloads](https://img.shields.io/github/downloads/zikani/simple_antivirus/total?color=1FE3A8&label=Downloads)](https://github.com/zikani/simple_antivirus/releases)
[![Release](https://img.shields.io/github/v/release/zikani/simple_antivirus?label=Release&color=1FE3A8)](https://github.com/zikani/simple_antivirus/releases/latest)
[![Definitions DB](https://img.shields.io/badge/Definitions%20DB-v1.3.4-4C8DFF)](data/signatures.json)
[![Issues](https://img.shields.io/github/issues/zikani/simple_antivirus?color=FFB238&label=Issues)](https://github.com/zikani/simple_antivirus/issues)
[![Forks](https://img.shields.io/github/forks/zikani/simple_antivirus?color=4C8DFF&label=Forks)](https://github.com/zikani/simple_antivirus/forks)
[![Pull Requests](https://img.shields.io/github/issues-pr/zikani/simple_antivirus?color=9B7CFF&label=Pull%20Requests)](https://github.com/zikani/simple_antivirus/pulls)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](packaging/installer/EULA.txt)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://www.python.org/)

**Sentinel** is an open-source endpoint protection suite with a PyQt6 desktop application, a headless CLI, a local HTTP service, a pluggable Python scanning engine, Windows native service/minifilter integration, and a signed threat-intelligence update pipeline.

> **Version note:** `sentinel/version.py` reports application version `1.3.3`, and the bundled `data/signatures.json` definition database is version `1.3.4` (`60,000` verified SHA-256 definitions, `515` YARA rules, `433` contextual indicators). The latest *published GitHub release* may lag the source tree; the release badge above always shows the real published release version.

</div>

---

## Highlights in v1.3.3 (Definitions DB v1.3.4)

- **Expanded threat intelligence (`v1.3.4` DB)** — `60,000` verified SHA-256 definitions (over `3x` the `19,069` seed baseline across URLhaus, MalwareBazaar, SophosLabs IoCs, ESET malware-ioc, Unit42, Nextron signature-base, AmnestyTech, StrangerealIntel, and Botvrij.eu), `515` provenance-verified YARA rules, and `433` contextual behavioral indicators.
- **10-module detection engine** — exact SHA-256, YARA433 contextual indicators, heuristics, PE static analysis, similarity/fuzzy hashing, ELF static analysis, document analysis, script analysis, and optional ClamAV signature scanning.
- **Broad archive & container coverage** — bounded inspection for ZIP, 7z, RAR, TAR/GZIP/XZ/BZ2, CAB, APK, OOXML/OLE2, CHM/MSI, DEB/RPM, legacy archive formats, OneNote, PyInstaller, and installer/SFX containers.
- **Behavioral & real-time protection** — filesystem event monitoring, startup/watch-path reconciliation, USB mass-storage auto-scanning, BadUSB composite-device alerts, and persistent recovery queues.
- **Recoverable quarantine vault** — encrypted, authenticated storage with verified restore, explicit unverified recovery, permanent deletion, audit records, and startup reconciliation.
- **Signed definition updates** — Ed25519 manifest/package verification, HTTPS transport, anti-rollback checks, trusted-key rotation, last-known-good backups, and automatic update scheduling.
- **Windows endpoint integration** — native service host, minifilter source, named-pipe IPC, Windows Event Log/ETW correlation, AMSI scanning, WFP network monitoring, process/obfuscation protection checks, tamper protection, and Windows Security Center registration.
- **Local service API** — `python -m sentinel.service` exposes a loopback REST API for scans, quarantine, updates, protection status, and jobs.
- **Desktop + CLI** — PyQt6 dashboard plus `python -m sentinel.cli` for scripted scans, status, USB monitoring, tamper checks, Windows integration, and kernel diagnostics.
- **No telemetry, no paywall** — all core protection features are local-first and GPL-3.0 licensed.

---

## Architecture

```text
PyQt6 Desktop / CLI / REST Client
              |
       SentinelEngine public API
              |
   ScanOrchestrator + Detector Registry
      /          |           \
 File Scanning Event Pipeline Response Policy
      |             |             |
 Detector Modules Integrations   Quarantine
 Archive Plugins USB/Behavioral Tamper/Audit
      +-------------+-------------+
                    |
        DefinitionStore + ScanCache
                    |
      Signed Updates + LKG Recovery
```

The authoritative scanning implementation lives under `sentinel/engine/`:

- `api.py`, `orchestrator.py`, `models.py`, `verdict.py`, `config.py`
- `detection/` — pluggable detector modules
- `scanning/` — traversal, snapshots, identity checks, cache, workers, USB monitor, and archive plugins
- `behavioral/` — runtime behavior telemetry
- `intelligence/` — authoritative SQLite definition store, signed updater, manifest verification, transport, ClamAV import, family classification, and auto-updater
- `response/` — quarantine vault, tamper guard/watchdog, audit log, recovery
- `integrations/` — Windows service bridge, event correlation, policy engine, Defender-parity checks, and Security Center registration

`sentinel/core/` contains Qt-compatible adapters and compatibility views used by the desktop app. `sentinel/cli/` and `sentinel/service/` are the headless entry points. `native/` contains Windows kernel/service source, `protocol/` contains IPC schemas, and `packaging/` contains installer/build assets.

---

## Released Files

The direct links below resolve to the latest published GitHub release assets. Asset names are stable across releases; the release badge shows the actual tag.

| Platform | Package | Direct Release Asset | Checksums |
| --- | --- | --- | --- |
| **Windows (x64)** | Windows executable / Inno Setup installer | [`Sentinel-windows-x64.exe`](https://github.com/zikani/simple_antivirus/releases/latest/download/Sentinel-windows-x64.exe) | [`SHA256SUMS.txt`](https://github.com/zikani/simple_antivirus/releases/latest/download/SHA256SUMS.txt) |
| **Windows (Portable)** | `.zip` with GUI, CLI, service, definitions, and config | [`Sentinel-windows-x64-portable.zip`](https://github.com/zikani/simple_antivirus/releases/latest/download/Sentinel-windows-x64-portable.zip) | [`SHA256SUMS.txt`](https://github.com/zikani/simple_antivirus/releases/latest/download/SHA256SUMS.txt) |
| **Linux (x64)** | Compressed Nuitka bundle (`.tar.gz`) | [`Sentinel-linux-x64.tar.gz`](https://github.com/zikani/simple_antivirus/releases/latest/download/Sentinel-linux-x64.tar.gz) | [`SHA256SUMS.txt`](https://github.com/zikani/simple_antivirus/releases/latest/download/SHA256SUMS.txt) |

> **Verify Downloads**: check files against `SHA256SUMS.txt` (`sha256sum -c SHA256SUMS.txt` on Linux/macOS, or `certutil -hashfile <file> SHA256` on Windows). Newer release pipelines may also attach per-file `.sha256` manifests.

> **Release status**: the source tree is version `1.3.3`; the currently published release assets may be from an earlier tag until a `v1.3.3` release is cut. Do not assume `/releases/download/v1.3.3/...` exists until the tag is published.

## Quick Start

### Run from source

```bash
git clone https://github.com/zikani/simple_antivirus.git
cd simple_antivirus
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python asset_generator.py
python main.py                    # PyQt6 desktop app
python -m sentinel.cli --help     # headless CLI
python -m sentinel.service        # local REST service on 127.0.0.1:8765
```

Windows source runs require the Windows-only dependencies in `requirements.txt`; Linux/macOS source runs can omit `pywin32`/`python-magic-bin` when installing selectively.

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module map, scan pipeline, engine boundaries, and data stores |
| [docs/API.md](docs/API.md) | `SentinelEngine`, models, service API, CLI, and integration entry points |
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Binary, source, Windows service/minifilter, and development setup |
| [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) | Trust boundaries, update signing, quarantine, tamper protection, and kernel notes |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | Repository layout, development workflow, tests, and release process |
| [DEEP_IMPLEMENTATION_PLAN.md](DEEP_IMPLEMENTATION_PLAN.md) | Engineering roadmap and benchmark goals |
| [docs/kernel/](docs/kernel/) | Windows minifilter/service requirements and development environment |

---

## Repository Structure

```text
.
├── main.py                     # Desktop entry point
├── sentinel/
│   ├── app.py                  # PyQt6 application bootstrap
│   ├── cli/                    # Headless CLI (`python -m sentinel.cli`)
│   ├── core/                   # Qt adapters, settings, scheduler, compatibility views
│   ├── engine/                 # Authoritative scanning/protection engine
│   │   ├── detection/          # Detector modules
│   │   ├── scanning/           # Traversal, archives, cache, USB monitor
│   │   ├── behavioral/         # Runtime behavior telemetry
│   │   ├── intelligence/       # Definitions, updates, provenance
│   │   ├── integrations/       # Windows service/events/security-center bridges
│   │   └── response/           # Quarantine, tamper, audit, recovery
│   ├── service/                # Local REST service (`python -m sentinel.service`)
│   └── ui/                     # PyQt6 pages/widgets
├── native/                     # Windows service host and minifilter WDK source
├── protocol/                   # IPC/protocol schemas
├── config/                     # Default configuration
├── data/                       # Bundled signed/verified definition JSON baseline
├── assets/                     # Generated UI/icon assets
├── docs/                       # User/developer documentation
├── packaging/                  # Installer script, Nuitka config, SBOM/build requirements
├── scripts/                    # Build, migration, benchmark, and maintenance scripts
└── tests/                      # Unit, integration, packaging, protocol, and kernel-contract tests
```

---

## Basic Usage

### Desktop

Launch `python main.py` or the installed `Sentinel.exe`. The dashboard exposes protection status, scans, quarantine, definitions, schedules, settings, firewall/VPN/privacy/performance pages, and module controls backed by `sentinel/core` adapters.

### CLI

```bash
python -m sentinel.cli version
python -m sentinel.cli status
python -m sentinel.cli scan /path/to/target --json
python -m sentinel.cli update
python -m sentinel.cli usb status
python -m sentinel.cli tamper verify
python -m sentinel.cli windows status
python -m sentinel.cli kernel status
```

### Local service

```bash
python -m sentinel.service
```

The service binds to `127.0.0.1:8765` by default and exposes endpoints for health, scans, scan jobs, quarantine, definitions, protection status, and USB state. See [docs/API.md](docs/API.md#5-local-rest-service--sentinelservice).

---

## Threat-Intel & Definitions

The bundled baseline lives in `data/signatures.json` (`schema_version: "2.0"`, definition package `1.3.4` with `60,000` verified SHA-256 definitions, `515` YARA rules, and `433` contextual indicators) and is imported into the authoritative SQLite `core_definitions.db` store. Runtime updates use signed manifests and packages; the engine keeps `definitions_lkg/` backups for recovery.

Important distinction:

- **Application version** — `sentinel/version.py` (`1.3.3` in this source tree).
- **Definition package version** — `data/signatures.json` / `core_definitions.db` metadata (`1.3.4` baseline).
- **GitHub release version** — the published tag shown by the Release badge (for example `v0.1.0` until a newer tag is published).

---

## Security Model (Summary)

- File snapshots are identity-pinned and revalidated; detector errors, timeouts, unsupported archives, and partial inspection cannot silently produce `CLEAN`.
- Verdicts are deterministic and evidence-backed via `VerdictPolicy`; weak contextual signals alone do not authorize quarantine.
- Quarantine artifacts are encrypted/authenticated and restores require verified metadata/hash checks unless explicit unverified recovery is requested.
- Definition updates require signed manifests/packages, trusted keys, monotonic versions, and LKG recovery.
- Windows kernel/service paths are optional integrations; user-mode protection remains available when native components are absent.

See [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) and [docs/kernel/THREAT_MODEL.md](docs/kernel/THREAT_MODEL.md) for details.

---

## Development

```bash
python -m compileall -q main.py sentinel/
python -m pytest
python scripts/generate_sbom.py --output dist/sbom.cdx.json
python scripts/benchmark_engine.py --help
```

Release builds are handled by `.github/workflows/release.yml` and `scripts/build_nuitka.py` / `scripts/build_installer.py`. Stable release asset names are:

- `Sentinel-windows-x64.exe`
- `Sentinel-windows-x64-portable.zip`
- `Sentinel-linux-x64.tar.gz`
- `SHA256SUMS.txt`

Versioned installer assets such as `SentinelAV-Setup-<version>-x64.exe` may also be attached by the release workflow.

---

## Repository & Community

- **Downloads & Releases**: [github.com/zikani/simple_antivirus/releases](https://github.com/zikani/simple_antivirus/releases)
- **Issues & Bug Reports**: [github.com/zikani/simple_antivirus/issues](https://github.com/zikani/simple_antivirus/issues)
- **Forks / Fork this Repository**: [github.com/zikani/simple_antivirus/forks](https://github.com/zikani/simple_antivirus/forks) ([Create Fork](https://github.com/zikani/simple_antivirus/fork))
- **Pull Requests**: [github.com/zikani/simple_antivirus/pulls](https://github.com/zikani/simple_antivirus/pulls)
- **GitHub Actions Workflows**: [Sentinel CI](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml) • [Sentinel Release](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml)

---

## License

Sentinel Security Suite is licensed under the [GNU General Public License v3.0](packaging/installer/EULA.txt).

---

<div align="center">

**Sentinel Security Suite** — local-first endpoint protection for Windows and Linux.

[Report an Issue](https://github.com/zikani/simple_antivirus/issues) • [Request a Feature](https://github.com/zikani/simple_antivirus/issues) • [Pull Requests](https://github.com/zikani/simple_antivirus/pulls) • [Contribute](docs/CONTRIBUTING.md) • [View Releases](https://github.com/zikani/simple_antivirus/releases)

</div>
