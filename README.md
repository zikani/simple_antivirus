# Sentinel Security Suite

<div align="center">

[![Sentinel CI](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml/badge.svg)](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml)
[![Sentinel Release](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml/badge.svg)](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml)
[![Downloads](https://img.shields.io/github/downloads/zikani/simple_antivirus/total?color=1FE3A8&label=Downloads)](https://github.com/zikani/simple_antivirus/releases)
[![Issues](https://img.shields.io/github/issues/zikani/simple_antivirus?color=FFB238&label=Issues)](https://github.com/zikani/simple_antivirus/issues)
[![Forks](https://img.shields.io/github/forks/zikani/simple_antivirus?color=4C8DFF&label=Forks)](https://github.com/zikani/simple_antivirus/forks)
[![Pull Requests](https://img.shields.io/github/issues-pr/zikani/simple_antivirus?color=9B7CFF&label=Pull%20Requests)](https://github.com/zikani/simple_antivirus/pulls)

![Release](https://img.shields.io/badge/Release-v1.3.1-1FE3A8)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![PyQt6](https://img.shields.io/badge/PyQt6-6.8%2B-green)
![License](https://img.shields.io/badge/License-GPL--3.0-emerald)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

**Open-source, privacy-first desktop security suite powered by an independent PyQt6-free Python scanning engine (`Sentinel Core`), headless CLI, authenticated local REST daemon, and Windows Nuitka + Inno Setup packaging.**

[Released Files](#-released-files) • [Highlights (v1.3.1)](#-highlights-in-v131) • [Detection Stack](#-detection-stack) • [CLI & Local REST API](#-headless-cli--local-rest-api) • [Installation](#-installation) • [Documentation](#-documentation) • [Community](#-repository--community)

</div>

---

## Highlights in v1.3.1

- **Expanded Verified Threat Intelligence** — Ships **`19,069` verified SHA-256 definitions** and **`161` provenance-checked YARA rules**, sourced and updated via `scripts/update_ioc_definitions.py` (ThreatFox, MalwareBazaar, URLhaus, Nextron `signature-base`, SophosLabs IoCs, Unit42, StrangerealIntel, and AmnestyTech).
- **Nine Specialized Static & Intelligence Detectors** — Adds `SimilarityDetector` (pure-Python PE ImpHash + bounded rolling fuzzy digests), PE Authenticode `WIN_CERTIFICATE` bounds validation, export metadata & large unsigned overlay checks, and per-rule YARA hit/latency telemetry.
- **Unified `ProtectionHealth` & Safe Update Verification** — Computes deterministic engine readiness (`active`, `degraded`, `failed`), adds `--verify-only` cryptographic manifest verification without DB mutation, and preserves full update audit history across Python API, CLI, and REST endpoints.
- **Native Windows Packaging & Supply-Chain SBOM** — Ships standalone Nuitka builds wrapped in an **Inno Setup 6** installer/uninstaller wizard (`SentinelAV-Setup-1.3.1-x64.exe`) and automated **CycloneDX 1.5 SBOM** generation in CI (`scripts/generate_sbom.py`).
- **Zero Telemetry & Zero Paywalls** — 100% local scanning, encrypted AES-GCM recoverable quarantine vault, and no sign-in walls or outbound cloud uploads.

---

## Released Files

Latest release builds and checksums are published on **[GitHub Releases](https://github.com/zikani/simple_antivirus/releases/latest)** via Nuitka native compilation and Inno Setup packaging *(replace `v1.3.1` in the URLs below with any target release tag)*:

| Platform | Package | Direct Release Asset URL (`v1.3.1` example) | Checksum |
| :--- | :--- | :--- | :--- |
| **Windows (x64)** | Inno Setup 6 Installer (`Sentinel.exe` + CLI + Service + Uninstaller) | [`SentinelAV-Setup-1.3.1-x64.exe`](https://github.com/zikani/simple_antivirus/releases/download/v1.3.1/SentinelAV-Setup-1.3.1-x64.exe) | [`.sha256`](https://github.com/zikani/simple_antivirus/releases/download/v1.3.1/SentinelAV-Setup-1.3.1-x64.exe.sha256) |
| **Windows (Portable)** | `.zip` (`Sentinel.exe` + `sentinel-cli.exe` + `sentinel-service.exe` + definitions/config) | [`SentinelAV-windows-x64-portable.zip`](https://github.com/zikani/simple_antivirus/releases/download/v1.3.1/SentinelAV-windows-x64-portable.zip) | [`.sha256`](https://github.com/zikani/simple_antivirus/releases/download/v1.3.1/SentinelAV-windows-x64-portable.zip.sha256) |
| **Linux (x64)** | Compressed Nuitka bundle (`.tar.gz`) | [`SentinelAV-linux-x64.tar.gz`](https://github.com/zikani/simple_antivirus/releases/download/v1.3.1/SentinelAV-linux-x64.tar.gz) | [`.sha256`](https://github.com/zikani/simple_antivirus/releases/download/v1.3.1/SentinelAV-linux-x64.tar.gz.sha256) |
| **Windows Kernel (CI)** | WDK 10 Minifilter (`sentinel_minifilter.sys` + `.inf.in`, unsigned telemetry artifact) | [`sentinel-minifilter-wdk-x64`](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml) | — |
| **All Platforms** | Combined SHA-256 checksums | [`SHA256SUMS.txt`](https://github.com/zikani/simple_antivirus/releases/download/v1.3.1/SHA256SUMS.txt) | — |

> **Verify Downloads**: Check downloaded installers and archives against `SHA256SUMS.txt` or per-file `.sha256` manifests (`certutil -hashfile SentinelAV-Setup-1.3.1-x64.exe SHA256` on Windows or `sha256sum -c SHA256SUMS.txt` on Linux).

---

## Repository & Community

- **Downloads & Releases**: [github.com/zikani/simple_antivirus/releases](https://github.com/zikani/simple_antivirus/releases)
- **Issues & Bug Reports**: [github.com/zikani/simple_antivirus/issues](https://github.com/zikani/simple_antivirus/issues)
- **Forks / Fork this Repository**: [github.com/zikani/simple_antivirus/forks](https://github.com/zikani/simple_antivirus/forks) ([Create Fork](https://github.com/zikani/simple_antivirus/fork))
- **Pull Requests**: [github.com/zikani/simple_antivirus/pulls](https://github.com/zikani/simple_antivirus/pulls)
- **GitHub Actions Workflows**: [Sentinel CI](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml) • [Sentinel Release](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml)

---

## Sentinel Core Engine

`sentinel/engine/` is an independent, **PyQt6-free** Python scanning engine powering the desktop UI, real-time `watchdog` monitor, CLI, local REST daemon, and automated test suite:

```python
from pathlib import Path
from sentinel.engine.api import SentinelEngine, ScanRequest

engine = SentinelEngine.default()
health = engine.get_protection_health()
print(health.state.value, health.definition_version)

result = engine.scan(ScanRequest(target=Path("sample.exe"), profile="standard"))
print(result.summary)
for item in result.files:
    print(item.path, item.status.value, item.verdict.value)
```

### Detection Stack

| Detector | Inspection Scope | Evidence Strength & Verdict Role |
| :--- | :--- | :--- |
| **`HashDetector`** | Streaming 64 KB SHA-256 matching + EICAR detection | `DEFINITIVE` (`malicious`) or safe `test_artifact` (never auto-quarantined) |
| **`YaraDetector`** | Isolated YARA rule compilation with per-rule hit & latency metrics | `STRONG` / `MODERATE` depending on rule severity |
| **`PEStaticAnalyzer`** | Pure-Python PE headers, RWX/packer sections, IAT APIs, TLS, Authenticode bounds, overlays | `WEAK_CONTEXT` / `MODERATE` structural evidence |
| **`SimilarityDetector`** | PE Import Hash (`imphash`) & bounded rolling fuzzy digests | Strictly `WEAK_CONTEXT` (corroborating cluster signal only) |
| **`ELFStaticAnalyzer`** | ELF header, PT_INTERP/PT_DYNAMIC anomalies, UPX/packed segments | `WEAK_CONTEXT` / `MODERATE` |
| **`DocumentStaticAnalyzer`** | OLE2/OOXML macro streams, PDF `/JavaScript` / `/OpenAction` / `/Launch` markers | `WEAK_CONTEXT` / `MODERATE` |
| **`ScriptStaticAnalyzer`** | Non-executing inspection of `.ps1`, `.bat`, `.vbs`, `.js`, `.py` obfuscation & cradles | `WEAK_CONTEXT` / `MODERATE` |
| **`SignatureIndicatorDetector`** | Provenance-backed filenames, registry persistence indicators, ports | `WEAK_CONTEXT` context signals |
| **`HeuristicDetector`** | High-risk double extensions, drop-folder staging heuristics | Strictly `WEAK_CONTEXT` (cannot force `malicious` alone) |

### Core Pipeline & Safety Guarantees

- **Bounded Streaming Pipeline & Content Cache** — Iterative `os.scandir(follow_symlinks=False)` traversal feeding a bounded worker pool with cooperative cancellation (`CancellationToken`) and a SQLite `ScanCache` keyed by content SHA-256, file metadata, engine version, and definition version.
- **Hardened Archive Inspection** — Recursive ZIP scanning enforcing maximum nesting depth (`<= 5`), expanded byte budget (`<= 256 MB`), entry count (`<= 1000`), compression ratio (`<= 100:1`), scan timeout, Zip-Slip traversal checks, and symlink rejection.
- **Recoverable Encrypted Quarantine** — Journaled vault state machine (`pending` → `stored` → `verified` → `restored` / `deleted`) using AES-GCM `.quar` envelopes, pre/post SHA-256 verification, restore collision protection, audit logs, and startup crash reconciliation.
- **Signed Intelligence Lifecycle** — Ed25519 & HMAC-SHA256 signed manifests, key revocation checks, strict SHA-256/YARA validation, anti-rollback protection, atomic DB staging, non-mutating verification, and last-known-good (`definitions_lkg`) rollback.

---

## Headless CLI & Local REST API

Both headless entrypoints run cleanly with **zero PyQt6 dependencies**.

### CLI Quick Reference (`python -m sentinel.cli`)

```bash
# Inspect protection state, detector readiness, cache stats, and update history
python -m sentinel.cli --json status

# Scan a file or folder with a chosen profile (quick | standard | full)
python -m sentinel.cli scan ./downloads --profile standard --json

# Verify a signed definition manifest without modifying the active database
python -m sentinel.cli update --file manifest.json --pubkey trusted.pub.pem --verify-only --json

# List and safely restore quarantined entries
python -m sentinel.cli quarantine list
python -m sentinel.cli quarantine restore <entry_id>
```

> Exit codes: `0` clean / success, `1` threat detected, `2` scan cancelled or incomplete, `3` operational error.

### Authenticated Local REST Daemon (`python -m sentinel.service`)

Binds strictly to loopback (`127.0.0.1:8765` by default) and requires `Authorization: Bearer <token>` on all operational endpoints:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Unauthenticated liveness & engine version probe |
| `GET` | `/api/v1/status` | Unified `ProtectionHealth`, detectors, definitions, update history, cache & vault counts |
| `POST` / `GET` | `/api/v1/scans`, `/api/v1/scans/{id}` | Submit bounded async scans, poll status/results, or `POST .../cancel` |
| `GET` | `/api/v1/threats` | Detected threat findings from recorded scan jobs |
| `GET` / `POST` | `/api/v1/definitions`, `/api/v1/definitions/update` | Inspect DB health/history; verify-only (`verify_only: true`) or apply signed updates |
| `GET` / `POST` | `/api/v1/quarantine`, `/api/v1/quarantine/{id}/restore` | List active quarantined items and trigger verified restore |

---

## Desktop Application Features

- **Eight Functional Desktop Pages** — **Status**, **Scans** (Quick/Full/Custom + Scheduled Scans), **Quarantine**, **Firewall**, **Performance**, **Privacy**, **Network / VPN**, and **Settings** (General, Advanced, Clear Cache, Exclusions, Definition Updates).
- **Real-Time Event Monitor** — Debounced `watchdog` monitor submitting stabilized writes to a bounded worker queue with tracked watch handles, vault/DB self-exclusion, and monitoring error telemetry.
- **Zero Lock-In** — Runs offline out of the box with no accounts, license keys, or background cloud telemetry.

---

## Installation

### Windows Installer (Recommended)

1. Download **`SentinelAV-Setup-1.3.1-x64.exe`** from **[GitHub Releases](https://github.com/zikani/simple_antivirus/releases/latest)**.
2. Verify its SHA-256 checksum against `SHA256SUMS.txt` or `.sha256`.
3. Run the Inno Setup 6 wizard (supports optional shell `"Scan with Sentinel"` context menu, PATH integration, and a dedicated Uninstall Wizard that **preserves your encrypted quarantine vault by default**).

### Run from Source

#### Prerequisites

- Python 3.11 or higher
- Windows 10/11 (primary), Linux (X11/Wayland or headless Xvfb), or macOS 12+

#### Quick Start

```bash
git clone https://github.com/zikani/simple_antivirus.git
cd simple_antivirus
python -m venv .venv
source .venv/bin/activate        # On Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python asset_generator.py
python main.py
```

### Build Installer & SBOM Locally

```bash
# Stage Nuitka binaries + Inno Setup installer (pass --dry-run to validate layout first)
python scripts/build_installer.py

# Generate CycloneDX 1.5 SBOM JSON and audit dependency pinning hygiene
python scripts/generate_sbom.py --output sbom-cyclonedx.json --strict-hygiene
```

For platform packages, Xvfb headless container setup, and Inno Setup build flags, see **[Installation Guide](docs/INSTALLATION.md)**.

---

## Repository Structure

```text
sentinel/
├── engine/         # PyQt6-free Core Engine (orchestrator, 9 detectors, verdict policy, intelligence, quarantine)
├── cli/            # Headless CLI (sentinel version/status/scan/update/quarantine)
├── service/        # Loopback Bearer-authenticated HTTP REST daemon & async job manager
├── core/           # Qt thread adapters, real-time watchdog monitor, scheduler, performance & settings
├── ui/             # PyQt6 desktop MainWindow, sidebar, theme, and 8 functional pages
└── utils/          # Frozen/Nuitka path resolution & cross-platform helpers
scripts/            # Nuitka & Inno Setup builders, IOC/YARA baseline builders, benchmarks, SBOM generator
packaging/installer/# Inno Setup script (sentinel_setup.iss) & GPL-3.0 EULA
native/             # WDK C minifilter source (sentinel_minifilter) & SCM host (sentinel_service)
data/               # Verified baseline threat definitions (signatures.json v1.3.1)
tests/              # Engine, detection, scanning, intelligence, security, packaging & UI test suites
```

---

## Documentation

- **[Engineering & Product Roadmap](plan.md)** — Completed Sentinel Core milestones and K0–K4 kernel integration status
- **[Architecture Documentation](docs/ARCHITECTURE.md)** — `sentinel/engine/` architecture, native service bridge, verdict policy, concurrency, and quarantine safety
- **[Security Architecture](docs/SECURITY_ARCHITECTURE.md)** — Hardening controls, cryptographic guarantees, and threat mitigations
- **[API Documentation](docs/API.md)** — `SentinelEngine`, `sentinel.engine.integrations`, detectors, intelligence updater, and quarantine service
- **[Kernel Integration Docs](docs/kernel/THREAT_MODEL.md)** — Threat model, WDK driver requirements, IPC protocol, VM testing, and Safe Mode recovery
- **[Installation Guide](docs/INSTALLATION.md)** — Setup for Windows, Linux, macOS, and headless Xvfb
- **[Contributing Guide](docs/CONTRIBUTING.md)** — CI/CD workflows, security checks, and testing

---

## Testing & Verification

```bash
QT_QPA_PLATFORM=offscreen pytest -v
```

Tests cover `tests/engine/`, `tests/detection/`, `tests/scanning/`, `tests/intelligence/`, `tests/response/`, `tests/security/`, `tests/windows/`, `tests/integration/`, packaging/SBOM contracts (`tests/test_packaging_nuitka_inno.py`), and native C contract checks in `native/sentinel_service/`.

---

## Scope & Limitations Disclaimer

> **Security Scope & Kernel Status**: Sentinel Core provides production user-mode file inspection, static analysis, archive checks, encrypted quarantine, plus the K0–K4 native service C host, telemetry-first minifilter C source, protocol schemas, and PyQt6-free event correlator/policy adapters. Live Windows `.sys` WDK compilation, Driver Verifier VM lifecycle testing, and Microsoft WHQL signing attestation are not yet completed; Sentinel must not be relied upon as a standalone replacement for signed commercial kernel endpoint protection until those release gates pass.
