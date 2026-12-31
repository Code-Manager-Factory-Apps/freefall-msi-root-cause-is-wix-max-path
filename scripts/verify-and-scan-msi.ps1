[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$MsiPath,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$CertPath,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutJson,

    [Parameter(Mandatory = $false)]
    [string]$ClientExePath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Test-AuthenticodeTarget {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $resolved = (Resolve-Path -LiteralPath $FilePath).Path
    $sig = Get-AuthenticodeSignature -LiteralPath $resolved
    $sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $resolved).Hash.ToLowerInvariant()

    $signerSubject = $null
    $signerThumbprint = $null
    if ($sig.SignerCertificate) {
        $signerSubject = $sig.SignerCertificate.Subject
        $signerThumbprint = $sig.SignerCertificate.Thumbprint
    }

    $timestamperSubject = $null
    if ($sig.TimeStamperCertificate) {
        $timestamperSubject = $sig.TimeStamperCertificate.Subject
    }

    return [ordered]@{
        path                = $resolved
        filename            = (Split-Path -Leaf $resolved)
        sha256              = $sha256
        status              = $sig.Status.ToString()
        status_message      = $sig.StatusMessage
        valid               = ($sig.Status -eq [System.Management.Automation.SignatureStatus]::Valid)
        signer_subject      = $signerSubject
        signer_thumbprint   = $signerThumbprint
        timestamper_subject = $timestamperSubject
        is_os_binary        = [bool]$sig.IsOSBinary
    }
}

function Invoke-DefenderScan {
    param([Parameter(Mandatory = $true)][string]$TargetPath)

    $candidates = @()
    $defaultPath = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"
    if (Test-Path -LiteralPath $defaultPath) {
        $candidates += $defaultPath
    }

    $platformRoot = Join-Path $env:ProgramData "Microsoft\Windows Defender\Platform"
    if (Test-Path -LiteralPath $platformRoot) {
        $platformBins = Get-ChildItem -Path $platformRoot -Filter "MpCmdRun.exe" -File -Recurse -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending |
            Select-Object -ExpandProperty FullName
        if ($platformBins) {
            $candidates += $platformBins
        }
    }

    $mpCmdRun = $candidates | Select-Object -First 1
    if (-not $mpCmdRun) {
        return [ordered]@{
            tool      = "Microsoft Defender (MpCmdRun.exe)"
            status    = "not_available"
            summary   = "Microsoft Defender scan unavailable: MpCmdRun.exe was not found on this runner."
            reason    = "MpCmdRun.exe not found in '$defaultPath' or '$platformRoot'."
            exit_code = $null
            output    = ""
        }
    }

    Write-Host "Running Microsoft Defender scan: $mpCmdRun -Scan -ScanType 3 -File $TargetPath"
    $rawOutput = (& $mpCmdRun -Scan -ScanType 3 -File $TargetPath -DisableRemediation 2>&1 | Out-String).Trim()
    $exitCode = $LASTEXITCODE

    if ($exitCode -eq 0) {
        return [ordered]@{
            tool      = "Microsoft Defender (MpCmdRun.exe)"
            status    = "clean"
            summary   = "Microsoft Defender scan passed with 0 threats detected."
            reason    = ""
            exit_code = $exitCode
            output    = $rawOutput
        }
    }

    if ($exitCode -eq 2) {
        return [ordered]@{
            tool      = "Microsoft Defender (MpCmdRun.exe)"
            status    = "malicious"
            summary   = "Microsoft Defender detected a threat in the scanned MSI."
            reason    = if ($rawOutput) { $rawOutput } else { "MpCmdRun.exe returned exit code 2 (threat detected)." }
            exit_code = $exitCode
            output    = $rawOutput
        }
    }

    $reasonText = if ($rawOutput) {
        "MpCmdRun.exe exited with code $exitCode: $rawOutput"
    } else {
        "MpCmdRun.exe exited with code $exitCode (Defender service may be disabled or unavailable)."
    }

    return [ordered]@{
        tool      = "Microsoft Defender (MpCmdRun.exe)"
        status    = "not_available"
        summary   = "Microsoft Defender scan did not complete cleanly (exit code $exitCode)."
        reason    = $reasonText
        exit_code = $exitCode
        output    = $rawOutput
    }
}

if (-not (Test-Path -LiteralPath $MsiPath)) {
    throw "MsiPath does not exist: $MsiPath"
}
if (-not (Test-Path -LiteralPath $CertPath)) {
    throw "CertPath does not exist: $CertPath"
}
if ($ClientExePath -and -not (Test-Path -LiteralPath $ClientExePath)) {
    throw "ClientExePath does not exist: $ClientExePath"
}

$msiResolved = (Resolve-Path -LiteralPath $MsiPath).Path
$certResolved = (Resolve-Path -LiteralPath $CertPath).Path
$certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certResolved)
$thumbprint = $certObj.Thumbprint

# Trust public .cer in Cert:\LocalMachine\Root (never CurrentUser\Root, which hangs headless Windows CI)
$localMachineRoot = "Cert:\LocalMachine\Root"
$rootCertPath = Join-Path $localMachineRoot $thumbprint
$importedToRoot = $false
$trustCleanedUp = $false
$msiSig = $null
$clientExeSig = $null
$defenderScan = $null

try {
    if (-not (Test-Path -LiteralPath $rootCertPath)) {
        Write-Host "Temporarily trusting certificate '$thumbprint' in $localMachineRoot..."
        Import-Certificate -FilePath $certResolved -CertStoreLocation $localMachineRoot | Out-Null
        $importedToRoot = $true
    } else {
        Write-Host "Certificate '$thumbprint' is already present in $localMachineRoot."
    }

    $msiSig = Test-AuthenticodeTarget -FilePath $msiResolved
    if ($ClientExePath) {
        $clientExeSig = Test-AuthenticodeTarget -FilePath $ClientExePath
    }

    $defenderScan = Invoke-DefenderScan -TargetPath $msiResolved
} finally {
    if ($importedToRoot -and (Test-Path -LiteralPath $rootCertPath)) {
        Write-Host "Removing temporary trust certificate '$thumbprint' from $localMachineRoot..."
        Remove-Item -LiteralPath $rootCertPath -Force -ErrorAction Stop
    }
    if ($importedToRoot -and (Test-Path -LiteralPath $rootCertPath)) {
        throw "CLEANUP FAILURE: Temporary certificate '$thumbprint' was not removed from $localMachineRoot."
    }
    $trustCleanedUp = $true
}

# Guarantee defender_scan always has non-empty summary and reason when not_available
if (-not $defenderScan.summary) {
    $defenderScan.summary = "Microsoft Defender scan status: $($defenderScan.status)."
}
if ($defenderScan.status -eq "not_available" -and -not $defenderScan.reason) {
    $defenderScan.reason = "Microsoft Defender scanner was unavailable on this host."
}

$msiValid = ($msiSig.valid -and $msiSig.signer_thumbprint -eq $thumbprint)
$clientValid = if ($ClientExePath) { ($clientExeSig.valid -and $clientExeSig.signer_thumbprint -eq $thumbprint) } else { $true }
$defenderOk = ($defenderScan.status -eq "clean")
$overallPass = ($msiValid -and $clientValid -and $defenderOk)

$report = [ordered]@{
    verified_at_utc  = (Get-Date).ToUniversalTime().ToString("o")
    status           = if ($overallPass) { "PASS" } else { "FAIL" }
    msi_path         = $msiResolved
    cert_path        = $certResolved
    cert_thumbprint  = $thumbprint
    trust_store      = $localMachineRoot
    trust_cleaned_up = $trustCleanedUp
    signatures       = [ordered]@{
        msi        = $msiSig
        client_exe = $clientExeSig
    }
    defender_scan    = $defenderScan
}

Write-Utf8NoBom -Path $OutJson -Content ($report | ConvertTo-Json -Depth 8)
Write-Host "Wrote verification and scan report to '$OutJson' (status: $($report.status))."

if (-not $overallPass) {
    Write-Error "Verification failed: msi_valid=$msiValid, client_exe_valid=$clientValid, defender_status=$($defenderScan.status)"
    exit 1
}

exit 0
