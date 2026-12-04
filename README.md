# Sentinel Security Suite

<div align="center">

[![Sentinel CI](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml/badge.svg)](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml)
[![Sentinel Release](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml/badge.svg)](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml)
[![Downloads](https://img.shields.io/github/downloads/zikani/simple_antivirus/total?color=1FE3A8&label=Downloads)](https://github.com/zikani/simple_antivirus/releases)
[![Issues](https://img.shields.io/github/issues/zikani/simple_antivirus?color=FFB238&label=Issues)](https://github.com/zikani/simple_antivirus/issues)
[![Forks](https://img.shields.io/github/forks/zikani/simple_antivirus?color=4C8DFF&label=Forks)](https://github.com/zikani/simple_antivirus/forks)
[![Pull Requests](https://img.shields.io/github/issues-pr/zikani/simple_antivirus?color=9B7CFF&label=Pull%20Requests)](https://github.com/zikani/simple_antivirus/pulls)

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![PyQt6](https://img.shields.io/badge/PyQt6-6.8%2B-green)
![License](https://img.shields.io/badge/License-GPL--3.0-emerald)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

**An open-source, Windows-first desktop security suite featuring an independent Python malware-scanning engine (`Sentinel Core`) and a PyQt6 desktop interface.**

[Released Files](#-released-files) • [Installation](#-installation) • [Sentinel Core Engine](#-sentinel-core-engine) • [Documentation](#-documentation) • [Community](#-repository--community)

</div>

---

## Released Files

Latest release builds and checksums are published on **[GitHub Releases](https://github.com/zikani/simple_antivirus/releases/latest)** via Nuitka native compilation and Inno Setup packaging:

| Released File | Platform | Format & Compiler | Included Components | Download |
| :--- | :--- | :--- | :--- | :--- |
| **`SentinelAV-Setup-<version>-x64.exe`** | Windows 10/11 (x64) | Inno Setup 6 Installer & Uninstall Wizard (Nuitka) | `Sentinel.exe` (Desktop GUI), `sentinel-cli.exe`, `sentinel-service.exe`, Start Menu/Desktop shortcuts, optional PATH & Explorer `"Scan with Sentinel"` context menu, safe Quarantine-preserving Uninstaller | [Latest Release](https://github.com/zikani/simple_antivirus/releases/latest) |
| **`SentinelAV-windows-x64-portable.zip`** | Windows 10/11 (x64) | Portable ZIP Archive (Nuitka standalone + onefile) | Pre-staged `Sentinel.exe`, `sentinel-cli.exe`, `sentinel-service.exe`, definitions (`data/`), config (`config/`), icons (`assets/`), and docs | [Latest Release](https://github.com/zikani/simple_antivirus/releases/latest) |
| **`SentinelAV-linux-x64.tar.gz`** | Linux (x64) | Compressed Tarball (`tar.gz`, Nuitka) | `sentinel` (Desktop GUI), `sentinel-cli`, `sentinel-service`, definitions, config, icons, and docs | [Latest Release](https://github.com/zikani/simple_antivirus/releases/latest) |
| **`SHA256SUMS.txt`** | All Platforms | Plain-text SHA-256 Manifest | Cryptographic SHA-256 verification digests for all release binaries and archives | [Latest Release](https://github.com/zikani/simple_antivirus/releases/latest) |
| **`sentinel_minifilter.sys`** *(CI WDK Artifact)* | Windows (x64) | WDK 10 Kernel Minifilter Binary + `sentinel_minifilter.inf.in` | Unsigned experimental telemetry minifilter artifact built by **Sentinel CI** (`wdk-driver-build`) | [CI Artifacts](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml) |

> **Verify Downloads**: Check downloaded installers and archives against `SHA256SUMS.txt` (`certutil -hashfile SentinelAV-Setup-<version>-x64.exe SHA256` on Windows or `sha256sum -c SHA256SUMS.txt` on Linux).

---

## Repository & Community

- **Downloads & Releases**: [github.com/zikani/simple_antivirus/releases](https://github.com/zikani/simple_antivirus/releases)
- **Issues & Bug Reports**: [github.com/zikani/simple_antivirus/issues](https://github.com/zikani/simple_antivirus/issues)
- **Forks / Fork this Repository**: [github.com/zikani/simple_antivirus/forks](https://github.com/zikani/simple_antivirus/forks) ([Create Fork](https://github.com/zikani/simple_antivirus/fork))
- **Pull Requests**: [github.com/zikani/simple_antivirus/pulls](https://github.com/zikani/simple_antivirus/pulls)
- **GitHub Actions Workflows**: [Sentinel CI](https://github.com/zikani/simple_antivirus/actions/workflows/ci.yml) • [Sentinel Release](https://github.com/zikani/simple_antivirus/actions/workflows/release.yml)

---

## Sentinel Core Engine

`sentinel/engine/` is an independent, **PyQt6-free** Python user-mode scanning engine that powers the desktop UI, real-time monitor, CLI callers, and automated tests:

```python
from pathlib import Path
from sentinel.engine.api import SentinelEngine, ScanRequest

engine = SentinelEngine.default()
result = engine.scan(ScanRequest(target=Path("sample.exe"), profile="standard"))

print(result.summary)
for item in result.files:
    print(item.path, item.status.value, item.verdict.value)
```

### Core Capabilities
- **Verified Native Detection** — Streaming 64 KB SHA-256 matching with definition provenance, safe EICAR `test_artifact` classification, content/magic-byte file identification, and isolated YARA rule compilation (`yara-python`).
- **Safe Static & Archive Inspection** — Bounds-checked pure-Python PE parser (section entropy, Authenticode presence, API context), non-executing script analysis (`.ps1`/`.bat`/`.vbs`/`.js`/`.py`), and hardened ZIP scanning enforcing nesting depth, expanded byte budget, entry count, compression ratio, timeout, Zip-Slip traversal checks, and symlink rejection.
- **Bounded Streaming Pipeline & Persistent Cache** — Iterative `os.scandir(follow_symlinks=False)` traversal into a bounded worker pool with cooperative cancellation and a persistent SQLite `ScanCache` keyed by content SHA-256 and definition/engine versions (wired to **Settings → Clear Cache**).
- **Recoverable Encrypted Quarantine** — State-machine isolated vault (`pending` → `stored` → `verified` → `restored` / `deleted`) using AES-GCM `.quar` envelopes, SHA-256 verification, collision checks on restore, audit logs, and startup crash reconciliation.
- **Signed Definition Updates** — Ed25519 / HMAC-SHA256 manifest signing, strict SHA-256 & YARA validation, anti-rollback protection, atomic staging, and last-known-good rollback snapshots.

---

## Desktop Application Features

- **Open Source & Fully Unlocked** — No login gates, paywalls, or external telemetry uploads. Scanning remains strictly local by default.
- **Real-Time Event Monitor** — Debounced `watchdog` monitor submitting stabilized files to a bounded worker queue with tracked watch handles, vault self-exclusion, and monitoring error telemetry.
- **Eight Functional Desktop Pages** — **Status**, **Scans** (Quick/Full/Custom + Schedules), **Quarantine**, **Firewall**, **Performance**, **Privacy**, **Network / VPN**, and **Settings** (General, Advanced, Clear Cache, Exclusions, Definitions).

---

## Installation

### Windows Installer (Recommended)

Download **`SentinelAV-Setup-<version>-x64.exe`** from **[GitHub Releases](https://github.com/zikani/simple_antivirus/releases/latest)** and follow the setup wizard. To build the Nuitka executables and Inno Setup installer locally, run `python scripts/build_installer.py` (see [Installation Guide](docs/INSTALLATION.md)).

### Run from Source

#### Prerequisites

- Python 3.11 or higher
- Windows 10/11 (primary), Linux (X11/Wayland or headless Xvfb), or macOS

#### Quick Start

```bash
git clone https://github.com/zikani/simple_antivirus.git
cd simple_antivirus
pip install -r requirements.txt
python asset_generator.py
python main.py
```

For platform specifics, Nuitka/Inno Setup builds, and headless container display setup (`Xvfb` + `noVNC`), see [Installation Guide](docs/INSTALLATION.md).

---

## Documentation

- **[Engineering & Product Roadmap](plan.md)** — Completed Sentinel Core milestones and K0–K4 kernel integration status
- **[Architecture Documentation](docs/ARCHITECTURE.md)** — `sentinel/engine/` architecture, native service bridge, verdict policy, concurrency, and quarantine safety
- **[API Documentation](docs/API.md)** — `SentinelEngine`, `sentinel.engine.integrations`, detectors, intelligence updater, and quarantine service
- **[Kernel Integration Docs](docs/kernel/THREAT_MODEL.md)** — Threat model, WDK driver requirements, IPC protocol, VM testing, and Safe Mode recovery
- **[Installation Guide](docs/INSTALLATION.md)** — Setup for Windows, Linux, macOS, and headless Xvfb
- **[Contributing Guide](docs/CONTRIBUTING.md)** — CI/CD workflows, security checks, and testing

---

## Testing & Verification

```bash
QT_QPA_PLATFORM=offscreen pytest -v
```

Tests are organized across `tests/engine/`, `tests/detection/`, `tests/scanning/`, `tests/intelligence/`, `tests/response/`, `tests/windows/`, `tests/integration/`, and desktop service/UI test modules, alongside native C contract tests in `native/sentinel_service/` and `native/sentinel_minifilter/`.

---

## Scope & Limitations Disclaimer

> **Security Scope & Kernel Status**: Sentinel Core provides production user-mode file inspection, static analysis, archive checks, encrypted quarantine, plus the K0–K4 native service C host, telemetry-first minifilter C source, protocol schemas, and PyQt6-free event correlator/policy adapters. Live Windows `.sys` WDK compilation, Driver Verifier VM lifecycle testing, and Microsoft WHQL signing attestation are not yet completed; Sentinel must not be relied upon as a standalone replacement for signed commercial kernel endpoint protection until those release gates pass.
