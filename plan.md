# Sentinel Security Suite — Windows-First Production Roadmap

## Executive Summary

Sentinel Security Suite is an open-source (GPL-3.0) PyQt6 desktop security suite engineered **Windows-first** with **Linux (and macOS) secondary support**. All features and protection modules are free and unlocked with zero login gates, paywalls, or remote telemetry.

- **Current Phase**: User-Mode Beta / Hardening (`v1.0.0-alpha` → `v1.0.0`)
- **Primary Target**: Windows 10 / Windows 11 (x64)
- **Secondary Targets**: Desktop Linux (X11/Wayland + headless Xvfb/noVNC) and macOS
- **Automated Verification**: **69 passing pytest unit/UI tests** (`25` legacy skipped UI stubs), syntax/bytecode build checks, and GitHub Actions CI/CD workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`)

---

## 1. Current Implementation Progress

### 1.1 Completed & Verified Components
- ✅ **Window Chrome & Navigation (`sentinel/ui/main_window.py`, `sentinel/ui/styles.py`)**
  - PyQt6 desktop architecture (`Qt.WindowType.Window | Qt.WindowType.CustomizeWindowHint` without `FramelessWindowHint`) paired with `_WindowControlBar` (drag move, double-click maximize/restore, minimize, maximize, close)
  - Smooth animated collapsible sidebar (`248px` ↔ `76px` via `QParallelAnimationGroup`) and cached `QPainter` pens/brushes in `StatusRing` and `ToggleSwitch`
  - Multi-resolution application/window/tray icons (`asset_generator.py` → `16px`–`512px`)
  - `QSystemTrayIcon` integration (`Show/Hide`, `Quick Scan`, master `Protection ON/OFF`, `Quit`, `minimize_to_tray`)
- ✅ **Eight Functional Pages (`sentinel/ui/pages/`)**
  - **Status**: `StatusRing`, monthly SQLite stats, quick-action cards, 6 unlocked module toggles, bounded live thread-safe `ActivityLogger` stream (`<= 150` rows), Alerts & Help/EICAR dialogs
  - **Scans**: Quick, Full, and Custom folder scans (`ScanEngine` `QThread`), `ScanScheduler` summary/dialog, live progress, manual Quarantine/Delete actions, and batched scan history table
  - **Quarantine**: Isolated file vault (`quarantine/`), Restore to original path, Permanent Delete
  - **Firewall**: Live socket inspection (`psutil.net_connections()`), suspicious port matching against `SignatureDatabase`, persistent allow/block monitoring rules in SQLite
  - **Performance**: Non-blocking CPU/RAM/disk telemetry (`psutil.cpu_percent(interval=None)` + visibility-gated refresh timer), `os.scandir` async junk scanner worker (`_JunkScanWorker`), Windows Registry / Linux XDG autostart listing & toggling, SQLite `VACUUM`, live Process & Memory Inspector
  - **Privacy**: Dynamic `0–100` posture score with recommendations, local privacy toggles, and background `_TraceScanWorker` trace cleanup
  - **Network / VPN**: Live adapter interface table, tunnel detection (`tun`, `tap`, `wg`, `utun`, `tailscale`, etc.), DNS display, installed VPN CLI detection, `.ovpn` / `.conf` profile inspection
  - **Settings**: Complete **General settings** (`auto_quarantine`, `realtime_on_startup`, `start_minimized`, `minimize_to_tray`, `notifications`) and **Advanced settings** (`max_file_size_mb`, `scan_large_files`, `heuristic_sensitivity`, `yara_enabled`, `behavioral_enabled`, `scan_cache_enabled` + Clear Cache, `local_diagnostics`, `excluded_extensions`, JSON Export/Import/Reset Defaults), excluded folders, virus definition reload
- ✅ **Core Security Services (`sentinel/core/`)**
  - `SignatureDatabase`: Auto-seeded SQLite store (`signatures.db`) from `data/signatures.json`
  - `SignatureChecker`: EICAR, MD5 + SHA-256 hash lookup, compiled YARA rules (`yara-python`), filename behavioral signatures, suspicious/double extensions, and sensitivity-scaled heuristics
  - `RealTimeProtection`: `watchdog` file system monitor with folder/extension exclusions, size limits, and auto-quarantine
  - `ScanScheduler`: Recurring `ONCE`/`HOURLY`/`DAILY`/`WEEKLY`/`MONTHLY` scheduler (`scheduled_scans.json`)
- ✅ **CI/CD & Developer Tooling**
  - GitHub Actions CI (`ci.yml`) across `windows-latest` and `ubuntu-latest` (Python 3.11 & 3.12) + security linting + PyInstaller build check
  - GitHub Actions Release pipeline (`release.yml`) for tagged Windows & Linux artifacts + `SHA256SUMS.txt`
  - Isolated test fixtures (`tests/conftest.py`) and resilient headless container launcher (`scripts/dev_boot.sh`)

### 1.2 Known Gaps & Technical Debt in Current Codebase
- ⚠️ **Placeholder Signature Hashes (`data/signatures.json`)**: Contains dummy placeholders and empty-file MD5 (`d41d8cd98f00b204e9800998ecf8427e`), which triggers false positives on 0-byte files.
- ⚠️ **Windows Startup Re-Enable Stub (`sentinel/core/performance.py`)**: Disabling a `Run` registry entry deletes the key; re-enabling is currently a no-op (`# Need to restore from backup`).
- ⚠️ **Windows DNS Parsing (`sentinel/ui/pages/vpn_page.py`)**: `_read_dns_servers()` only reads `/etc/resolv.conf` (returns `"System managed"` on Windows).
- ⚠️ **Unencrypted Quarantine (`sentinel/core/quarantine.py`)**: Isolated binaries are moved unencrypted with original extensions intact.
- ⚠️ **UI-Only Protection Modules**: `web_shield`, `email_guard`, `ransomware_shield`, and `behavior_shield` persist toggles without dedicated blocking engines; `firewall` inspects sockets passively without modifying Windows Firewall/WFP rules; `sites_blocked` stat is never incremented.
- ⚠️ **Custom Window Chrome on Windows (`sentinel/ui/main_window.py`)**: Uses `Qt.WindowType.Window | Qt.WindowType.CustomizeWindowHint` without native `WM_NCCALCSIZE`/`WM_NCHITTEST` handling for Windows 10/11 Aero Snap and edge resize.
- ⚠️ **GUI-Coupled Background Lifecycle**: Real-time monitoring and scheduled scans stop when the desktop process exits (no Windows Service).
- ⚠️ **Scanner & Scheduler Caching Debt**: `ScanEngine` ignores `max_workers=4` and keeps scan cache scoped per scan run (`SettingsPage._clear_scan_cache` clears a separate instance); `SignatureDatabase` properties open connections without `with closing(...)`; `ScheduledScan` monthly day `29–31` fails on shorter months.

---

## 2. Windows-First Production Roadmap

### Phase 1: Immediate Stabilization & Core Fixes (Weeks 1–2)
**Priority**: Critical

- [x] **Migrate GUI to PyQt6 & Eliminate Main-Thread UI Stalls (`sentinel/ui/`, `sentinel/core/performance.py`, `requirements.txt`)**
  - Migrated all Qt widgets, pages, `asset_generator.py`, tests, and headless launcher from PyQt5 to PyQt6 (`PyQt6>=6.8.0`) and updated runtime dependencies (`Pillow>=13.0.0`, `psutil>=7.0.0`, `watchdog>=6.0.0`, `cryptography>=44.0.0`, `yara-python>=4.5.1`)
  - Made `PerformanceMonitor.get_system_health()` non-blocking (`interval=None`), replaced slow `rglob("*")` junk/trace walks with `os.scandir`, moved junk/trace scans onto `QThread` workers, gated `PerformancePage` timer on visibility, cached `QPainter` pens, and capped `StatusPage.log_list` at 150 rows
- [ ] **Clean & Harden Signature Feeds (`data/signatures.json`, `sentinel/core/signature_db.py`)**
  - Remove empty-file MD5 (`d41d8cd98f00b204e9800998ecf8427e`), trivial hashes, and placeholder strings
  - Tighten overly broad `Ransomware_Pattern` YARA rule to avoid false positives on documentation
  - Wrap all `SignatureDatabase` SQLite connections in `with closing(...)`
  - Normalize `/` vs `\` separators for `heuristic_folders` matching across Windows and Linux
- [ ] **Encrypt & Defang Quarantine (`sentinel/core/quarantine.py`)**
  - Encrypt quarantined payloads (AES-GCM / Windows DPAPI) into `.quar` envelopes
  - Record SHA-256 hash and file size in `sentinel.db`; strip execute ACLs (`icacls` / `chmod`)
- [ ] **Fix Scanner, Cache & Scheduler**
  - Share a persistent/SQLite clean-file metadata cache wired cleanly to **Settings → Clear Cache**
  - Implement true worker-pool scanning (`max_workers`) and streaming directory traversal
  - Clamp `ScheduledScan` monthly `day_of_month` to month length and store `watchdog` watch handles for proper `_unwatch_directory`

### Phase 2: Windows-First User-Mode Security Enhancements (Weeks 3–6)
**Priority**: High

- [ ] **Windows Desktop Integration (`sentinel/ui/main_window.py`, `sentinel/app.py`)**
  - Handle `WM_NCCALCSIZE` and `WM_NCHITTEST` via `nativeEvent` for Windows 10/11 Aero Snap, edge resize, and DWM shadow while keeping no OS titlebar
  - Apply `DwmSetWindowAttribute` (`DWMWA_USE_IMMERSIVE_DARK_MODE`, Win11 rounded corners) and High-DPI (`AA_EnableHighDpiScaling`)
  - Add native Windows Action Center toast notifications (`winotify` / WinRT)
- [ ] **Windows Firewall Rule Enforcement (`sentinel/ui/pages/firewall_page.py`)**
  - Integrate Windows Defender Firewall via COM (`HNetCfg.FwPolicy2`) / `netsh advfirewall` so `ALLOW`/`BLOCK` rules enforce real per-port and per-executable traffic policies
- [ ] **PE Binary & Authenticode Verification (`sentinel/core/signatures.py`)**
  - Parse PE headers (`pefile` / `lief`) for high-entropy packed sections and suspicious IAT imports (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`)
  - Verify Authenticode digital signatures via `WinVerifyTrust` (`ctypes` / `pywin32`) to reduce false positives on signed software
  - Inspect NTFS `Zone.Identifier` (Mark-of-the-Web) alternate data streams on downloaded executables
- [ ] **Windows Persistence, DNS & USB Auditing**
  - Fix `toggle_startup_program` enable/disable on Windows by backing up disabled keys to `Sentinel\DisabledRun` / `StartupApproved`
  - Query real Windows DNS server addresses (`Get-DnsClientServerAddress` / `iphlpapi`) in `VPNPage`
  - Audit Windows Services, Scheduled Tasks (`Schedule.Service`), WMI Event Subscriptions, `Winlogon`, and `IFEO` hijacks
  - Watch `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL`) to auto-scan newly inserted USB/removable drives
- [ ] **Windows Background Service + Archive & Signed Feed Updates**
  - Split `RealTimeProtection` and `ScanScheduler` into an elevated Windows Service (`pywin32` / SCM) communicating over authenticated Named Pipe IPC with the PyQt UI
  - Unpack nested archives (`.zip`, `.msi`, `.iso`, `.cab`, `.docm`/`.xlsm` macros) prior to YARA/hash inspection
  - Implement Ed25519-signed differential definition updates (MalwareBazaar / YARA-Forge / ClamAV feeds)

### Phase 3: Kernel-Level Commercial Windows EPP/EDR Architecture (Weeks 7–14)
**Priority**: High (C / Windows Driver Kit + Service Bridge)

- [ ] **File System Minifilter Driver (`FltMgr` / KMDF)**
  - Intercept `IRP_MJ_CREATE`, `IRP_MJ_WRITE`, and `IRP_MJ_SET_INFORMATION` pre-operation callbacks for synchronous pre-execution blocking (`STATUS_ACCESS_DENIED`)
  - Communicate verdicts over `FltCreateCommunicationPort` to Sentinel’s privileged user-mode scanning service
- [ ] **AMSI Provider (`IAntimalwareProvider`)**
  - Register COM AMSI provider DLL to inspect in-memory PowerShell, VBScript, JScript, VBA macros, and `.NET` assemblies before execution
- [ ] **Kernel Callbacks & Anti-Tamper Self-Protection**
  - `PsSetCreateProcessNotifyRoutineEx`, `PsSetCreateThreadNotifyRoutine`, and `PsSetLoadImageNotifyRoutine` for real-time process-tree telemetry and injection detection
  - `CmRegisterCallbackEx` to block unauthorized tampering with `Run` keys, `SafeBoot`, and Sentinel service keys
  - `ObRegisterCallbacks` to strip `PROCESS_TERMINATE` / `PROCESS_VM_WRITE` handles on Sentinel service and UI processes
  - Acquire EV Code Signing certificate and Microsoft WHQL driver attestation
- [ ] **WFP Callout Driver, Web Shield & Ransomware Rollback**
  - Implement Windows Filtering Platform (`fwps`) callout driver for per-flow inspection, malicious/phishing DNS/SNI blocking (feeding `sites_blocked`), and one-click host network containment
  - Deploy hidden canary files + kernel write/rename velocity & entropy scoring + automatic process suspension (`PsSuspendProcess`)
  - Block unauthorized `vssadmin` / WMI Shadow Copy deletion attempts to preserve clean VSS snapshots
  - Subscribe to `Microsoft-Windows-Threat-Intelligence` (`ETW-Ti`) for unbacked RWX memory and process hollowing detection

### Phase 4: Secondary Linux & macOS Parity (Weeks 15–16)
**Priority**: Medium

- [ ] **Linux System Roots & Daemon**: Include `/` (excluding `/proc`, `/sys`, `/dev`, `/run`) in `full_scan_roots()`; add optional `systemd` unit + `fanotify` (`FAN_OPEN_EXEC_PERM`) / eBPF LSM pre-execution daemon
- [ ] **Linux Firewall & DNS Parity**: Back `FirewallPage` rules with `nftables`/`ufw`; resolve `systemd-resolved` / `nmcli` DNS state
- [ ] **macOS Parity**: Optional `EndpointSecurity` (`ES_EVENT_TYPE_AUTH_EXEC`) and `launchd` daemon

### Phase 5: Packaging, Signing & Release Pipeline (Weeks 17–18)
**Priority**: High

- [ ] **GitHub Actions CI/CD (Implemented)**
  - `ci.yml`: Compile/lint, security scan (`bandit`), matrix tests on `windows-latest` & `ubuntu-latest` (Python 3.11 & 3.12), and PyInstaller build validation
  - `release.yml`: Tagged (`v*.*.*`) automated builds for Windows (`Sentinel-windows-x64.exe` + ZIP) and Linux (`Sentinel-linux-x64.tar.gz`), optional Authenticode signing (`WINDOWS_CERT_PFX_B64`), `SHA256SUMS.txt`, and GitHub Release publishing
- [ ] **Windows Installer (WiX Toolset MSI / Inno Setup EXE)**
  - Silent deployment (`/quiet`), Windows Service registration, tray auto-start, uninstaller cleanup, and winget manifest

---

## 3. Release Gates & Quality Targets

| Gate | Target | Current Baseline |
|------|--------|------------------|
| Automated Unit & UI Tests | >85% coverage across `sentinel/core/` | **69 passing tests** (`25` legacy skipped UI tests to modernize) |
| Windows & Linux CI | Green on `windows-latest` + `ubuntu-latest` (Py 3.11, 3.12) | Configured in `.github/workflows/ci.yml` |
| Static Security Scan | Zero high-severity `bandit` findings | Enforced in CI `lint-and-security` job |
| Quarantine Safety | Encrypted + non-executable `.quar` storage | Plain file move (targeted in Phase 1) |
| Packaging & Checksums | Signed Windows binary + `SHA256SUMS.txt` | Configured in `.github/workflows/release.yml` |

---

**Document Version**: 2.1
**Last Updated**: 2026-11-29
**Owner**: Sentinel Open-Source Contributors
**Status**: Active Development — PyQt6 Windows-First Roadmap
