# Kernel Driver Crash & Boot Recovery Runbook

If a driver regression, conflict, or service failure impacts system stability, follow this documented recovery procedure.

## 1. Standard Live Unload & Uninstall

Run from an elevated PowerShell / Command Prompt:

```powershell
sc.exe stop SentinelService
fltmc unload sentinel_minifilter
sc.exe delete SentinelService
pnputil /delete-driver sentinel_minifilter.inf /uninstall /force
```

Verify removal with `fltmc filters` (confirm `sentinel_minifilter` is absent).

## 2. Safe Mode Recovery (If System Fails to Boot Normally)

1. Hold **Shift** while clicking Restart (or allow Windows Recovery Environment `WinRE` to trigger after failed boots).
2. Navigate to **Troubleshoot -> Advanced options -> Startup Settings -> Restart -> Press `4` or `F4` (Safe Mode)**.
3. Open an elevated Command Prompt and disable both the driver and service:
   ```cmd
   reg add HKLM\SYSTEM\CurrentControlSet\Services\sentinel_minifilter /v Start /t REG_DWORD /d 4 /f
   reg add HKLM\SYSTEM\CurrentControlSet\Services\SentinelService /v Start /t REG_DWORD /d 4 /f
   ```
   (`Start = 4` sets `SERVICE_DISABLED` so neither component loads on reboot.)
4. Reboot into normal Windows and collect `%SystemRoot%\Minidump\` / `MEMORY.DMP` for WinDbg analysis (`!analyze -v`).

## 3. WinRE Offline Registry Recovery (If Safe Mode Is Inaccessible)

1. Boot into **WinRE -> Command Prompt**.
2. Load offline `SYSTEM` hive (`reg load HKLM\OFFLINE_SYS C:\Windows\System32\config\SYSTEM`).
3. Set `Start = 4` (`REG_DWORD`) under `HKLM\OFFLINE_SYS\ControlSet001\Services\sentinel_minifilter` and `SentinelService`.
4. Unload hive (`reg unload HKLM\OFFLINE_SYS`) and reboot.
