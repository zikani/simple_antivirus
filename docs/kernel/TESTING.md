# Kernel & Native Service Testing Strategy

## 1. Host & CI Portable Test Layers (Run Without Windows Kernel)

- **Native callback source-contract tests** (`tests/windows/test_minifilter_source_contract.py`): verify that registry notification classes use their matching WDK information structures and that failed process, image, Object Manager, and registry callback registrations are not silently discarded. These static checks do not prove that callbacks register or behave correctly on Windows; WDK and VM validation remain mandatory.

- **Native C Protocol & Service Core Tests** (`native/sentinel_service/tests/test_service_protocol.c`, `native/sentinel_minifilter/tests/test_minifilter_contract.c`):
  - Validates magic/version rejection, oversized payload rejection, invalid enum handling, string bounds/termination, bounded ring-queue overflow accounting, policy deadline fallback transitions, and client disconnect recovery.
- **Python Protocol, TOCTOU, Policy & Pipeline Integration Tests** (`tests/windows/test_protocol_and_policy.py`, `tests/integration/test_windows_kernel_pipeline.py`):
  - Validates JSON schemas, `WindowsServiceBridge` error handling, `MockDriverEventSource` event streaming into `SentinelEngine` (PyQt6-free), event deduplication/correlation, TOCTOU file replacement detection, queue overload drop visibility, and `audit_only` vs `controlled_enforce` policy modes.

## 2. Isolated Windows VM Kernel Verification (K1–K5 Release Gates)

> **Never test live malware on developer workstations.** Use benign corpus fixtures and standard EICAR test files (`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`).

1. **Static & WDK Analysis**: Compile with MSVC `/W4 /WX`, run Static Driver Verifier (SDV) and CodeQL Driver ruleset.
2. **Load / Attach / Unload Lifecycle**: Load via `fltmc load sentinel_minifilter`, verify instance attachment (`fltmc instances`), cleanly unload (`fltmc unload sentinel_minifilter`) across repeated cycles under `verifier /standard`.
3. **Fault Injection & Resilience**:
   - Kill/restart `SentinelService.exe` during active filesystem I/O; verify driver experiences zero hang and emits `timeout_fallback` counters accurately.
   - Corrupt IPC messages / replay old policy versions / connect from unprivileged standard user token; verify rejection and zero crash.
   - Exercise NTFS reparse points, junctions, hard links, Alternate Data Streams (`file.txt:stream`), and sudden USB volume dismount.
4. **Performance Benchmarking**: Measure clean Windows baseline vs attached K1 telemetry vs K3 audit-only across `10,000` small-file creates, archive unpacks, and build workloads. Publish exact conditions and results before advancing stages.


## Process lifecycle telemetry integration

The minifilter event record and native service wire record carry the process creation
timestamp (100-ns units) and parent PID. The process notification callback emits
create and exit records; image-load notifications resolve the process object and
attach the same creation timestamp so PID reuse cannot merge generations. The
native service converts these records into a dedicated `process_event` IPC message
with a JSON payload consumed by the Python engine's process identity tracker.

This is source-level integration coverage only. Validate the updated C ABI with
the Windows WDK build, then exercise process create/image-load/exit ordering,
rapid PID reuse, service disconnect/reconnect, and Driver Verifier in an isolated
Windows VM before deployment.
