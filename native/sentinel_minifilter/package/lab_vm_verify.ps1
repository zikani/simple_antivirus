<#
.SYNOPSIS
    Disposable Windows VM acceptance script for Sentinel test-signed minifilter.
    Requires Administrator privileges in a dedicated test VM with testsigning enabled.
#>
[CmdletBinding()]
param(
    [string]$PackageDir = "native/sentinel_minifilter/out/x64/Release/package",
    [switch]$EnableDriverVerifier,
    [switch]$TeardownAfterCheck
)

$ErrorActionPreference = "Stop"

$bcdText = (& bcdedit /enum "{current}" | Out-String)
if ($bcdText -notmatch 'testsigning\s+Yes') {
    throw "Lab VM requires 'bcdedit /set testsigning on' and reboot before loading test-signed drivers."
}

$certPath = Join-Path $PackageDir "sentinel_lab_test.cer"
if (Test-Path $certPath) {
    Import-Certificate -FilePath $certPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Import-Certificate -FilePath $certPath -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
}

$infPath = Join-Path $PackageDir "sentinel_minifilter.inf"
if (-not (Test-Path $infPath)) {
    throw "Missing INF file: $infPath"
}

if ($EnableDriverVerifier) {
    # Standard pool, I/O verification, deadlock detection & security checks (0x000009BB)
    & verifier /flags 0x000009BB /driver sentinel_minifilter.sys | Out-Null
}

& rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 (Resolve-Path $infPath).Path
& fltmc load sentinel_minifilter
$instances = (& fltmc instances -f sentinel_minifilter | Out-String)
Write-Host $instances

# Verification evidence markers (honest status: never fabricate pass results)
Write-Host "=== SENTINEL MINIFILTER ACCEPTANCE CHECKLIST ==="
try {
    $dvQuery = (& verifier /querysettings 2>&1 | Out-String)
    Write-Host "DRIVER_VERIFIER_SETTINGS:"
    Write-Host $dvQuery.Trim()
} catch {
    Write-Host "DRIVER_VERIFIER_SETTINGS: unavailable"
}

$poolmon = Get-Command poolmon.exe -ErrorAction SilentlyContinue
if ($poolmon) {
    Write-Host "POOL_TAG_SNAPSHOT: poolmon_available_run_before_and_after_soak (tag=SnMf)"
} else {
    Write-Host "POOL_TAG_SNAPSHOT: not_run_poolmon_missing"
}

Write-Host "SURFACE_ROLLBACK_CHECK: manual_review_required (verify rolling back FILEOPEN leaves REGISTRY/TAMPER_WRITE unchanged)"
Write-Host "OFFLINE_KILL_SWITCH_CHECK: manual_review_required (run 'sentinel kernel kill-switch' and verify telemetry_only + zero surfaces)"
Write-Host "FAIL_OPEN_SERVICE_STOP_CHECK: manual_review_required (stop SentinelService and verify normal file opens succeed)"

if ($TeardownAfterCheck) {
    & fltmc unload sentinel_minifilter
    & rundll32.exe setupapi.dll,InstallHinfSection DefaultUninstall 132 (Resolve-Path $infPath).Path
    if ($EnableDriverVerifier) {
        & verifier /reset | Out-Null
    }
}
