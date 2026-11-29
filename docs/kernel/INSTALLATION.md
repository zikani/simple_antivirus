# Kernel Driver & Native Service Installation Guide

## Prerequisites & Signing Policy

- **Development / Isolated VM Testing (K1–K4)**: Requires test-signed driver package inside an isolated VM with `testsigning on` and pre-install snapshot.
- **Production Release (K5)**: Requires official Microsoft-assigned Filter Manager altitude, EV/Code-Signing certificate attestation via Microsoft Hardware Dev Center (WHQL), and a signed `.cat` catalog. **End users must never be asked to disable Secure Boot, HVCI, or enable Test Signing.**

## Service & Driver Installation Sequence

1. **Install & Register Native Service (`SentinelService.exe`)**:
   ```powershell
   sc.exe create SentinelService binPath= "C:\Program Files\Sentinel\SentinelService.exe" start= demand obj= LocalSystem
   sc.exe description SentinelService "Sentinel Core privileged IPC & Filter Manager host service"
   ```
   - Default startup type during K1–K3 testing is `demand` (manual start) rather than `boot` (`SERVICE_BOOT_START`) so boot paths remain unaffected until K4/K5 stability gates pass.
2. **Stage INF Driver Package (`sentinel_minifilter.inf`)**:
   - Ensure `Altitude` in the generated `.inf` matches your test or Microsoft-assigned value.
   - Install via elevated command prompt:
     ```powershell
     pnputil /add-driver sentinel_minifilter.inf /install
     ```
3. **Load & Verify Attachment**:
   ```powershell
   fltmc load sentinel_minifilter
   fltmc instances -f sentinel_minifilter
   sc.exe start SentinelService
   ```

## Atomic Upgrade & Rollback

- Stop `SentinelService` gracefully before unloading `sentinel_minifilter` (`fltmc unload sentinel_minifilter`).
- Verify zero active handle references (`fltmc filters`), install the new signed `.sys`/`.cat`/`.inf` package, restart the service, and verify `health_report` `protocol_version == 1`. If health checks fail, revert to the previous signed package and restart `SentinelService`.
