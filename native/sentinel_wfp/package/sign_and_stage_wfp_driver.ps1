<#
.SYNOPSIS
    Stages, catalog-generates, and test-signs sentinel_wfp.sys/.inf/.cat
    for isolated Windows lab VMs (testsigning on) and CI verification.
    Defaults runtime policy to audit_only; never claims WHQL/EV attestation.
#>
[CmdletBinding()]
param(
    [string]$SysPath = "native/sentinel_wfp/out/x64/Release/sentinel_wfp.sys",
    [string]$InfTemplate = "native/sentinel_wfp/package/sentinel_wfp.inf.in",
    [string]$StageDir = "native/sentinel_wfp/out/x64/Release/package",
    [string]$DriverVersion = "1.3.4.0",
    [switch]$CreateTestCert
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $SysPath)) {
    throw "WFP driver binary not found: $SysPath"
}
if (-not (Test-Path $InfTemplate)) {
    throw "INF template not found: $InfTemplate"
}

New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
$ResolvedStageDir = (Resolve-Path $StageDir).Path
$StagedSys = Join-Path $ResolvedStageDir "sentinel_wfp.sys"
$StagedInf = Join-Path $ResolvedStageDir "sentinel_wfp.inf"
$StagedCat = Join-Path $ResolvedStageDir "sentinel_wfp.cat"

Copy-Item -Force $SysPath $StagedSys

$dateStr = (Get-Date -Format "MM/dd/yyyy")
$infBody = Get-Content -Raw -Encoding UTF8 $InfTemplate
$infBody = $infBody -replace 'DriverVer\s*=[^\r\n]*', "DriverVer   = $dateStr,$DriverVersion"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($StagedInf, $infBody, $utf8NoBom)

$kitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
$inf2cat = Get-ChildItem $kitsRoot -Recurse -Filter "inf2cat.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x86\\' -or $_.FullName -match '\\x64\\' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1
$signtool = Get-ChildItem $kitsRoot -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1

$signingMode = "unsigned"
if ($inf2cat) {
    $infOut = (& $inf2cat.FullName "/driver:$ResolvedStageDir" "/os:10_X64,Server10_X64" 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "Inf2Cat failed with exit code $LASTEXITCODE`:`n$infOut"
    }
}

if ($CreateTestCert -and $signtool) {
    $cert = Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.Subject -eq "CN=Sentinel WFP Lab TestSigning" } |
        Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject "CN=Sentinel WFP Lab TestSigning" `
            -KeyUsage DigitalSignature `
            -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3") `
            -CertStoreLocation "Cert:\CurrentUser\My"
    }
    $pfxPath = Join-Path $ResolvedStageDir "sentinel_wfp_lab_test.pfx"
    $certCerPath = Join-Path $ResolvedStageDir "sentinel_wfp_lab_test.cer"
    $rngBytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rngBytes)
    $ephemeralPwd = [System.Convert]::ToBase64String($rngBytes)
    $securePwd = ConvertTo-SecureString -String $ephemeralPwd -Force -AsPlainText
    try {
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $securePwd | Out-Null
        Export-Certificate -Cert $cert -FilePath $certCerPath | Out-Null

        $signSysOut = (& $signtool.FullName sign /fd SHA256 /f $pfxPath /p $ephemeralPwd $StagedSys 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) {
            throw "SignTool failed signing $StagedSys`:`n$signSysOut"
        }
        if (Test-Path $StagedCat) {
            $signCatOut = (& $signtool.FullName sign /fd SHA256 /f $pfxPath /p $ephemeralPwd $StagedCat 2>&1 | Out-String)
            if ($LASTEXITCODE -ne 0) {
                throw "SignTool failed signing $StagedCat`:`n$signCatOut"
            }
        }
    } finally {
        Remove-Item -Force $pfxPath -ErrorAction SilentlyContinue
    }
    $signingMode = "test_signed"
}

$manifest = @{
    driver_name = "sentinel_wfp"
    driver_version = $DriverVersion
    signing_mode = $signingMode
    default_policy_mode = "audit_only"
    whql_attested = $false
    inf_staged = (Test-Path $StagedInf)
    cat_generated = (Test-Path $StagedCat)
    sys_hash_sha256 = (Get-FileHash -Algorithm SHA256 $StagedSys).Hash.ToLowerInvariant()
}
$manifestJson = $manifest | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $ResolvedStageDir "wfp_package_manifest.json"), $manifestJson, $utf8NoBom)
Write-Host "Staged WFP callout driver package ($signingMode) at $ResolvedStageDir"
