<#
.SYNOPSIS
    Phase 0 repeatable Windows VM acceptance & evidence collector harness for Sentinel AV.
    MUST ONLY be executed inside a disposable Windows VM with testsigning enabled.
    Records truthful OS, WDK/driver, service, policy, Driver Verifier, crash dump, and
    rollback observations into a structured JSON report — never fabricates pass results.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "artifacts/windows_vm_evidence",
    [string]$MinifilterPackageDir = "native/sentinel_minifilter/out/x64/Release/package",
    [string]$WfpPackageDir = "native/sentinel_wfp/out/x64/Release/package",
    [string]$DriverVerifierFlags = "0x000009BB",
    [string]$PolicyVersion = "audit_only_default",
    [switch]$EnableDriverVerifier,
    [switch]$RunLabScripts,
    [switch]$TeardownAfterCheck
)

$ErrorActionPreference = "Stop"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$ResolvedOut = (Resolve-Path $OutputDir).Path
$ReportPath = Join-Path $ResolvedOut "vm_evidence_report.json"

$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$osCaption = if ($osInfo) { [string]$osInfo.Caption } else { "unknown" }
$osBuild = if ($osInfo) { [string]$osInfo.BuildNumber } else { "unknown" }
$osVersion = if ($osInfo) { [string]$osInfo.Version } else { "unknown" }

$bcdText = ""
$testSigningOn = $false
try {
    $bcdText = (& bcdedit /enum "{current}" 2>&1 | Out-String)
    $testSigningOn = ($bcdText -match 'testsigning\s+Yes')
} catch {
    $testSigningOn = $false
}

$minidumpDir = Join-Path $env:SystemRoot "Minidump"
$minidumpsBefore = @()
if (Test-Path $minidumpDir) {
    $minidumpsBefore = @(Get-ChildItem -Path $minidumpDir -Filter "*.dmp" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
}

$mfResult = @{
    attempted = $false
    loaded = $false
    error = $null
    output = ""
}
$wfpResult = @{
    attempted = $false
    running = $false
    error = $null
    output = ""
}

if ($RunLabScripts) {
    if (-not $testSigningOn) {
        throw "Refusing to run lab scripts: testsigning is not enabled in this VM ('bcdedit /set testsigning on' + reboot required)."
    }

    $mfLab = Join-Path "native/sentinel_minifilter/package" "lab_vm_verify.ps1"
    if (Test-Path $mfLab) {
        $mfResult.attempted = $true
        try {
            $mfParams = @{ PackageDir = $MinifilterPackageDir }
            if ($EnableDriverVerifier) { $mfParams["EnableDriverVerifier"] = $true }
            if ($TeardownAfterCheck) { $mfParams["TeardownAfterCheck"] = $true }
            $mfOut = (& $mfLab @mfParams 2>&1 | Out-String)
            $mfResult.output = $mfOut.Trim()
            $mfResult.loaded = ($mfOut -match 'sentinel_minifilter')
        } catch {
            $mfResult.error = $_.Exception.Message
        }
    }

    $wfpLab = Join-Path "native/sentinel_wfp/package" "wfp_lab_verify.ps1"
    if (Test-Path $wfpLab) {
        $wfpResult.attempted = $true
        try {
            $wfpParams = @{ PackageDir = $WfpPackageDir }
            if ($EnableDriverVerifier) { $wfpParams["EnableDriverVerifier"] = $true }
            if ($TeardownAfterCheck) { $wfpParams["TeardownAfterCheck"] = $true }
            $wfpOut = (& $wfpLab @wfpParams 2>&1 | Out-String)
            $wfpResult.output = $wfpOut.Trim()
            $wfpResult.running = ($wfpOut -match 'RUNNING')
        } catch {
            $wfpResult.error = $_.Exception.Message
        }
    }
}

$minidumpsAfter = @()
if (Test-Path $minidumpDir) {
    $minidumpsAfter = @(Get-ChildItem -Path $minidumpDir -Filter "*.dmp" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
}
$newCrashDumps = @($minidumpsAfter | Where-Object { $minidumpsBefore -notcontains $_ })

$svcQuery = ""
$svcInstalled = $false
try {
    $svcQuery = (& sc.exe query SentinelService 2>&1 | Out-String)
    $svcInstalled = ($LASTEXITCODE -eq 0)
} catch {
    $svcInstalled = $false
}

$verifierQuery = ""
$verifierQueryAvailable = $false
try {
    $verifierQuery = (& verifier /querysettings 2>&1 | Out-String).Trim()
    $verifierQueryAvailable = ($LASTEXITCODE -eq 0)
} catch {
    $verifierQueryAvailable = $false
}

$poolmonCmd = Get-Command poolmon.exe -ErrorAction SilentlyContinue
$poolmonAvailable = [bool]$poolmonCmd

$latencySampleMs = $null
if ($svcInstalled) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        & sc.exe query SentinelService | Out-Null
        $sw.Stop()
        $latencySampleMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
    } catch {
        $sw.Stop()
        $latencySampleMs = $null
    }
}

$report = @{
    schema_version = "1.1.0"
    generated_at_utc = (Get-Date).ToUniversalTime().ToString("o")
    host = @{
        os_caption = $osCaption
        os_version = $osVersion
        os_build = $osBuild
        architecture = $env:PROCESSOR_ARCHITECTURE
        testsigning_enabled = $testSigningOn
    }
    harness = @{
        driver_verifier_enabled = [bool]$EnableDriverVerifier
        driver_verifier_flags = $DriverVerifierFlags
        teardown_after_check = [bool]$TeardownAfterCheck
        policy_version = $PolicyVersion
        run_lab_scripts = [bool]$RunLabScripts
    }
    components = @{
        sentinel_service = @{
            installed = $svcInstalled
            query_output = $svcQuery.Trim()
            query_latency_ms = $latencySampleMs
        }
        sentinel_minifilter = $mfResult
        sentinel_wfp = $wfpResult
    }
    acceptance_checks = @{
        independent_surface_rollback = @{
            status = if ($RunLabScripts -and $mfResult.loaded) { "manual_review_required" } else { "not_run" }
            command_hint = "sentinel kernel surface --rollback fileopen"
            note = "Verify rolling back FILEOPEN leaves REGISTRY and TAMPER_WRITE policy state unchanged."
        }
        offline_kill_switch = @{
            status = if ($RunLabScripts -and $mfResult.loaded) { "manual_review_required" } else { "not_run" }
            command_hint = "sentinel kernel kill-switch"
            note = "Verify active_mode transitions to telemetry_only, enabled_surfaces=0, and re-enable is rejected."
        }
        fail_open_service_stop = @{
            status = if ($RunLabScripts -and $svcInstalled) { "manual_review_required" } else { "not_run" }
            note = "Stop SentinelService and confirm file opens and outbound network traffic continue unaffected."
        }
        pool_tag_leak_check = @{
            status = if ($poolmonAvailable) { "manual_review_required" } else { "not_run" }
            poolmon_available = $poolmonAvailable
            tags = @("SnMf", "SnWf")
        }
        driver_verifier_snapshot = @{
            available = $verifierQueryAvailable
            output = $verifierQuery
        }
    }
    diagnostics = @{
        minidump_dir = $minidumpDir
        new_crash_dumps = $newCrashDumps
        rollback_instruction = "Restore disposable VM snapshot or run lab scripts with -TeardownAfterCheck and 'verifier /reset'."
    }
    validation_claim = "collected_evidence_only_requires_manual_review"
}

$json = $report | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($ReportPath, $json, $utf8NoBom)
Write-Host "Wrote Windows VM evidence report to $ReportPath"
