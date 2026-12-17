# built-in Windows protection Integration Plan — Sentinel Security Suite

**Target:** Windows 10 and Windows 11 x64  
**Purpose:** Replace the current registry/WMI-based imitation of antivirus registration with a supported, verifiable integration path.  
**Status:** Audit and implementation plan; no claim of Microsoft approval, MVI membership, or default-antivirus eligibility.

## 1. Executive decision

Sentinel must not try to force Microsoft built-in Windows protection Antivirus off. The operating system should manage the handover when a genuine third-party antivirus is recognized and reports healthy, current real-time protection.

The current implementation is not an acceptable production registration mechanism. It directly writes protected Windows Security Center provider registry keys, creates WMI instances, and attempts to disable built-in Windows protection through Set-MpPreference. These operations do not establish that Windows has accepted Sentinel as a supported primary antivirus.

**Decision:** remove the registry/WMI spoofing and direct built-in-protection-disable behavior. Build and validate Sentinel's actual protection capability first, then pursue Microsoft's supported third-party antivirus integration route, including MVI eligibility and signing requirements.

## 2. Source audit

Audited files on the repository default branch:

- sentinel/engine/integrations/windows_security_center.py
- packaging/installer/sentinel_setup.iss
- sentinel/core/realtime.py
- sentinel/engine/api.py
- sentinel/cli/main.py
- tests/windows/test_security_center.py
- DEEP_IMPLEMENTATION_PLAN.md

### 2.1 Critical findings

| ID | File / method | Finding | Required action |
|---|---|---|---|
| WDI-001 | windows_security_center.py::_write_provider_keys | Writes directly under HKLM\SOFTWARE\Microsoft\Security Center\Provider; this is the exact operation producing installer Error 5. | Remove as a registration mechanism. Do not change Windows ACLs or take ownership. |
| WDI-002 | windows_security_center.py::_wmi_register_instances | Attempts to create root/SecurityCenter2 WMI product instances with New-CimInstance. | Do not treat manually created WMI objects as supported registration. Use WMI only for read-only diagnostics where appropriate. |
| WDI-003 | windows_security_center.py::request_default_av | Calls Set-MpPreference -DisableRealtimeMonitoring $true. | Remove this command and all logic that tries to force built-in protection off. |
| WDI-004 | windows_security_center.py::query_status | Defines Sentinel as default when a matching WMI product is visible and its enabled bit is set. | Replace with truthful states: unknown, not registered, registered-but-not-primary, primary/accepted only when supported evidence exists, and protection degraded. |
| WDI-005 | sentinel_setup.iss [Registry] | Writes ten provider values directly into protected AV/antispyware registry paths. | Remove all Security Center provider registry entries. |
| WDI-006 | sentinel_setup.iss [Run] | Runs sentinel-cli.exe windows register after the installer already wrote the same provider keys. | Remove automatic fake registration. Installation must not fail when optional OS integration is unavailable. |
| WDI-007 | realtime.py::RealTimeProtection.enable | Starts watchdog filesystem observers and a worker, optional behavioral monitoring and USB monitoring. | Do not equate this with kernel-level, system-wide file interception or MVI-grade real-time protection. |
| WDI-008 | realtime.py::_compute_health | Health is based on observer/worker/recovery/watch-root conditions. | Extend health to include definition freshness, scan pipeline readiness, service/driver/event-source status, update health and remediation readiness. |
| WDI-009 | tests/windows/test_security_center.py | Tests currently assert that direct registry writes and WMI object creation constitute successful registration. | Replace with tests for diagnostics, failure handling, truthful status, no built-in-protection-disable calls and platform capability gating. |

### 2.2 Installer Error 5

The screenshot identifies the failing operation as:

    HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av\{Sentinel-GUID}
    RegCreateKeyEx failed; code 5. Access is denied.

This is consistent with WDI-001 and WDI-005. Administrator elevation is not a guarantee that a process can write to protected Windows-managed provider keys. The installer must not retry, take ownership, weaken ACLs, or silently create a fake registration.

### 2.3 Current real-time protection boundary

The desktop RealTimeProtection code uses the Python watchdog observer to monitor configured folders and reconcile missed events. The separate engine API can connect to a Sentinel native service and event correlator, but the repository's own implementation plan records the native service/IPC and WDK driver work as blocked pending Windows/MSVC/WDK validation.

Consequently, the presence of the UI's “real-time protection active” state or a running filesystem observer is not evidence that Sentinel currently provides complete system-wide antivirus interception. Do not advertise it as equivalent to a mature commercial AV until the native enforcement path and failure behavior are validated.

## 3. Windows compatibility strategy

### Windows 10

- Keep the desktop scanner, on-demand scanning, updates, quarantine and user-mode monitoring available.
- Support Windows 10 x64 only where the specific Windows release remains supported by Microsoft or by the customer's applicable LTSC/ESU servicing arrangement.
- Do not promise automatic Windows protection handover based on manually written registry keys or WMI entries.
- Pursue the Microsoft-supported third-party antivirus integration route and MVI requirements.
- Validate Windows 10 builds separately on clean VMs and upgraded installations.

### Windows 11

- Keep the same core product and protection contracts as Windows 10.
- Pursue the supported third-party antivirus registration path and MVI requirements.
- Evaluate the Windows Endpoint Security Platform separately. Microsoft's current documentation states that its initial supported client baseline begins with October 2026 Windows 11 releases (25H2 build 26200.9818 and 26H2 build 26300.9818), and initial client registration requires MVI membership and an appropriate Artifact Signing profile.
- Do not make WESP a dependency for older Windows 11 builds.

### Compatibility rule

A Windows version being able to run Sentinel does not automatically mean Sentinel is eligible to register as the primary antivirus on that version. Separate application compatibility, protection capability, registration eligibility, and Microsoft program approval in code, documentation and UI.

## 4. Target architecture

### 4.1 Protection engine

Before seeking primary-antivirus recognition, Sentinel must demonstrate:

1. Reliable real-time file inspection with measured event coverage and loss recovery.
2. A supported Windows service lifecycle: install, start, stop, upgrade, repair and uninstall.
3. A validated native event/enforcement design where required, with signed drivers and all applicable Microsoft testing gates.
4. A stable scan pipeline with bounded queues, timeouts, cancellation and explicit incomplete/error verdicts.
5. Current, authenticated and rollback-protected malware definitions.
6. Safe quarantine and remediation with identity revalidation and audit records.
7. Tamper protection that does not interfere with Windows security or recovery.
8. A fail-safe state when any required protection subsystem is unavailable.

A filesystem watcher is a useful layer, but must not be represented as complete system-wide protection on its own.

### 4.2 Windows integration layer

Create a small adapter boundary, for example:

- WindowsSecurityIntegration: capability detection and supported API adapter.
- WindowsProtectionStatus: normalized OS and Sentinel status.
- WindowsSecurityDiagnostics: read-only status collection and diagnostic notes.
- WindowsIntegrationPolicy: gates optional integration by OS build, signing state, program eligibility and product health.

Do not expose unsupported registry writes as a fallback. If the supported registration API is unavailable, show “Not eligible / not registered” and continue running in a clearly labelled compatible mode alongside built-in Windows protection.

### 4.3 Status model

Do not use a single Boolean called sentinel_is_default_av as the source of truth. Use separate fields:

- os_supported
- registration_supported
- registration_state
- sentinel_protection_state
- definitions_current
- realtime_pipeline_healthy
- native_service_healthy
- native_driver_healthy
- defender_realtime_state (observed, not controlled)
- primary_av_confirmed (true only when supported OS evidence confirms it)
- diagnostics[]

Unknown must remain unknown; do not convert query failure into “built-in protection disabled” or “Sentinel is default”.

## 5. Implementation phases

### Phase 0 — Stop unsafe behavior (P0)

- Remove the ten HKLM Security Center provider registry writes from Inno Setup.
- Remove the windows register and windows unregister installer hooks that depend on fake registration.
- Remove Set-MpPreference -DisableRealtimeMonitoring from request_default_av().
- Remove direct provider-key creation/deletion from the runtime registration path.
- Keep read-only diagnostics where they are supported and useful.
- Make optional integration failure non-fatal to installation.
- Update UI/CLI language so it never claims Sentinel is the default antivirus without confirmation.

**Acceptance:** fresh install succeeds on standard Windows 10/11 accounts; no writes to protected provider keys; no attempt to disable built-in Windows protection; built-in Windows protection remains enabled unless Windows itself changes its state after supported recognition.

### Phase 1 — Protection capability and health (P0)

- Audit actual file event coverage, watch roots, missed-event recovery and queue saturation.
- Audit the native service, named-pipe IPC and minifilter status independently from the Python observer.
- Build a single health aggregator with ACTIVE, DEGRADED, ERROR and STOPPED states.
- Include definition freshness, update failure, scanner readiness, event-source health, service/driver state and recovery backlog.
- Ensure UI status and CLI JSON derive from the same health model.
- Add tests proving missing native components cannot be reported as full system-wide protection.

**Acceptance:** every claimed protection capability has a testable health signal; incomplete coverage is visibly degraded; no UI “protected” claim when required components are missing.

### Phase 2 — Supported Microsoft integration research and eligibility (P1)

- Contact Microsoft through the Microsoft Virus Initiative process and confirm the current technical onboarding requirements for Sentinel's product category.
- Determine whether the organization meets MVI entry criteria, including a commercially available real-time product, update responsibility, industry reputation, NDA/program agreement, Trusted Signing and recent independent certification.
- Obtain the current partner technical documentation and supported registration API details under the applicable agreement.
- Confirm Windows 10 and Windows 11 API/build support with Microsoft rather than inferring it from registry/WMI behavior.
- Assess the Windows Endpoint Security Platform separately for supported Windows 11 builds and its Artifact Signing profile requirements.

**Acceptance:** written eligibility/technical requirements are documented; no private API is reverse engineered or shipped without authorization; no MVI membership or API access is claimed prematurely.

### Phase 3 — Implement supported registration adapter (P1; gated by Phase 2)

- Implement only the documented, authorized registration and status-reporting contract supplied by Microsoft.
- Report actual product health transitions promptly and reliably.
- Ensure registration is withdrawn or health is reported accurately when protection stops, definitions become stale or required components fail.
- Keep OS-specific adapters isolated from the core scanner.
- Provide explicit diagnostics for unsupported builds, missing signing, policy restrictions and API failures.

**Acceptance:** Windows Security displays Sentinel through the supported route on each approved test build; all state transitions are verified; failed registration never disables built-in Windows protection.

### Phase 4 — Independent validation and release (P1/P2)

- Complete independent antivirus testing/certification required by the current MVI criteria.
- Validate detection, false positives, remediation, performance, upgrade, rollback, uninstall and recovery.
- Run clean-install, upgrade, repair and uninstall tests on Windows 10 and Windows 11 VM matrices.
- Test Windows protection handover and automatic recovery when Sentinel becomes unhealthy or is removed.
- Complete applicable driver signing, WDK, Driver Verifier and HLK gates before enabling kernel enforcement.
- Publish precise supported OS builds and known limitations.

**Acceptance:** independent test evidence, signed production artifacts, clean CI/VM results, documented support matrix and no unresolved critical protection failures.

## 6. Required test matrix

| Scenario | Expected result |
|---|---|
| Windows 10 supported build, Sentinel installed but not MVI-eligible | Sentinel runs alongside built-in Windows protection; no fake default status. |
| Windows 11 older than WESP baseline | Legacy supported integration only if authorized/eligible; no WESP assumption. |
| Windows 11 supported WESP build without MVI/signing eligibility | WESP registration denied/omitted; built-in Windows protection remains available. |
| Windows 11 supported WESP build with approved eligibility and signing | Supported registration flow and status reporting are exercised. |
| Registry provider path returns access denied | No retry loop, no ACL change, no installer failure. |
| Sentinel real-time worker stops | Health becomes degraded/error; never report fully protected. |
| Definitions are stale or update verification fails | Report degraded protection; do not claim healthy primary AV. |
| Native service/driver unavailable | Report missing native coverage; do not claim kernel-level protection. |
| Sentinel is uninstalled | Remove only Sentinel-owned integration through the supported cleanup contract; Windows protection recovers normally. |
| built-in Windows protection remains active after Sentinel install | Report that Windows has not handed over; do not try to disable it. |

## 7. CLI and UI behavior

Replace the current windows default wording with status-oriented commands:

- sentinel windows status: read-only diagnostics.
- sentinel windows capabilities: OS/build and integration eligibility.
- sentinel protection health: actual Sentinel protection health.

Do not offer a command that directly disables built-in Windows protection. The UI should distinguish:

- Sentinel protection active — Sentinel's own validated components are healthy.
- Windows registration confirmed — Windows has recognized Sentinel through an approved route.
- Primary antivirus confirmed — supported OS evidence confirms Sentinel is primary.
- built-in Windows protection active — built-in Windows protection is still providing real-time protection.
- Degraded — Sentinel's required protection components are not healthy.

These are separate facts and must not be collapsed into a single green “Protected” badge.

## 8. Documentation and external requirements

Use current Microsoft documentation and partner guidance as the authority:

- Microsoft Virus Initiative criteria: https://learn.microsoft.com/en-us/microsoft-365/security/intelligence/virus-initiative-criteria
- Windows Security Center overview: https://learn.microsoft.com/en-us/windows/win32/devnotes/windows-security-center
- Windows Security / built-in Windows protection behavior: https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/windows-defender-security-center/windows-defender-security-center
- Windows Endpoint Security Platform requirements: https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-requirements
- ELAM prerequisites: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam-prerequisites

Microsoft's public documentation states that third-party security products use private APIs to register and report status to Windows Security. Do not implement or reverse-engineer private interfaces from public registry observations. Obtain the applicable authorized technical guidance through Microsoft's program.

## 9. Definition of done

Sentinel is not considered a supported primary antivirus merely because:

- a registry key exists;
- a WMI row can be created;
- the CLI returns success;
- a UI badge says “active”;
- a file watcher is running; or
- built-in Windows protection's real-time setting was manually changed.

The feature is complete only when Sentinel has independently validated real-time protection, approved registration capability, accurate health reporting, required signing/certification, and repeatable Windows 10/11 test evidence.

**Immediate next coding task:** implement Phase 0 only, then add regression tests. Do not attempt Phase 3 until Microsoft confirms the authorized integration path and Sentinel meets the required eligibility gates.
