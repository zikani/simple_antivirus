<#
.SYNOPSIS
    Disposable Windows VM acceptance script for Sentinel test-signed WFP callout driver.
    Requires Administrator privileges in a dedicated test VM with testsigning enabled.
#>
[CmdletBinding()]
param(
    [string]$PackageDir = "native/sentinel_wfp/out/x64/Release/package",
    [switch]$EnableDriverVerifier,
    [switch]$TeardownAfterCheck
)

$ErrorActionPreference = "Stop"

$bcdText = (& bcdedit /enum "{current}" | Out-String)
if ($bcdText -notmatch 'testsigning\s+Yes') {
    throw "Lab VM requires 'bcdedit /set testsigning on' and reboot before loading test-signed drivers."
}

$certPath = Join-Path $PackageDir "sentinel_wfp_lab_test.cer"
if (Test-Path $certPath) {
    Import-Certificate -FilePath $certPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Import-Certificate -FilePath $certPath -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
}

$infPath = Join-Path $PackageDir "sentinel_wfp.inf"
if (-not (Test-Path $infPath)) {
    throw "Missing WFP INF file: $infPath"
}

if ($EnableDriverVerifier) {
    # Standard pool, I/O verification, deadlock detection & security checks (0x000009BB)
    & verifier /flags 0x000009BB /driver sentinel_wfp.sys | Out-Null
}

& rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 (Resolve-Path $infPath).Path
& sc.exe start sentinel_wfp
$svcStatus = (& sc.exe query sentinel_wfp | Out-String)
Write-Host $svcStatus
if ($svcStatus -notmatch 'RUNNING') {
    throw "sentinel_wfp service did not reach RUNNING state."
}

Write-Host "=== SENTINEL WFP ACCEPTANCE CHECKLIST ==="
try {
    $dvQuery = (& verifier /querysettings 2>&1 | Out-String)
    Write-Host "DRIVER_VERIFIER_SETTINGS:"
    Write-Host $dvQuery.Trim()
} catch {
    Write-Host "DRIVER_VERIFIER_SETTINGS: unavailable"
}

$poolmon = Get-Command poolmon.exe -ErrorAction SilentlyContinue
if ($poolmon) {
    Write-Host "POOL_TAG_SNAPSHOT: poolmon_available_run_before_and_after_soak (tag=SnWf)"
} else {
    Write-Host "POOL_TAG_SNAPSHOT: not_run_poolmon_missing"
}

Write-Host "FAIL_OPEN_SERVICE_STOP_CHECK: manual_review_required (verify outbound traffic continues when SentinelService stops)"
Write-Host "EMERGENCY_AUDIT_CHECK: manual_review_required (verify IOCTL emergency audit revert clears block enforcement)"

if ($TeardownAfterCheck) {
    & sc.exe stop sentinel_wfp | Out-Null
    & rundll32.exe setupapi.dll,InstallHinfSection DefaultUninstall 132 (Resolve-Path $infPath).Path
    if ($EnableDriverVerifier) {
        & verifier /reset | Out-Null
    }
}
