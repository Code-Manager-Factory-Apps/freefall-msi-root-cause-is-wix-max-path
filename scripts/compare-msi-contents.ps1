[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$SignedMsi,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$UpstreamMsiUrl,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$UpstreamSha256,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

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

function Get-FileSha256Lower {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Get-BytesSha256Lower {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Test-BytesEqual {
    param(
        [Parameter(Mandatory = $true)][byte[]]$Left,
        [Parameter(Mandatory = $true)][byte[]]$Right
    )
    if ($Left.Length -ne $Right.Length) {
        return $false
    }
    for ($i = 0; $i -lt $Left.Length; $i++) {
        if ($Left[$i] -ne $Right[$i]) {
            return $false
        }
    }
    return $true
}

function Invoke-DownloadWithRetry {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$DestPath,
        [int]$MaxAttempts = 3
    )
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            Write-Host "Downloading upstream MSI (attempt $attempt/$MaxAttempts): $Url"
            Invoke-WebRequest -Uri $Url -OutFile $DestPath -UseBasicParsing
            if ((Test-Path -LiteralPath $DestPath) -and ((Get-Item -LiteralPath $DestPath).Length -gt 0)) {
                return
            }
        } catch {
            Write-Warning "Download attempt $attempt failed: $($_.Exception.Message)"
            if ($attempt -eq $MaxAttempts) {
                throw
            }
            Start-Sleep -Seconds (2 * $attempt)
        }
    }
}

function Invoke-MsiAdminExtract {
    param(
        [Parameter(Mandatory = $true)][string]$MsiPath,
        [Parameter(Mandatory = $true)][string]$TargetDir
    )
    if (-not (Test-Path -LiteralPath $TargetDir)) {
        New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
    }
    $resolvedMsi = (Resolve-Path -LiteralPath $MsiPath).Path
    $resolvedTarget = (Resolve-Path -LiteralPath $TargetDir).Path
    $args = @("/a", "`"$resolvedMsi`"", "/qn", "TARGETDIR=`"$resolvedTarget`"")
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $args -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "msiexec /a failed for '$resolvedMsi' with exit code $($proc.ExitCode)."
    }
}

function Get-ExtractedInventory {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    $map = [ordered]@{}
    $files = Get-ChildItem -Path $RootDir -File -Recurse | Sort-Object FullName
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($RootDir.Length).TrimStart('\', '/').Replace('\', '/')
        # msiexec /a copies the source .msi into the root of TARGETDIR; exclude it from payload comparison
        if ($rel -match '^[^/]+\.msi$') {
            continue
        }
        $map[$rel] = [ordered]@{
            path       = $rel
            full_path  = $f.FullName
            size_bytes = [int64]$f.Length
            sha256     = (Get-FileSha256Lower -Path $f.FullName)
        }
    }
    return $map
}

function Read-ZipAppComponents {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    $zipStart = -1

    for ($i = 0; $i -le ($bytes.Length - 4); $i++) {
        if ($bytes[$i] -eq 0x50 -and $bytes[$i + 1] -eq 0x4B -and $bytes[$i + 2] -eq 0x03 -and $bytes[$i + 3] -eq 0x04) {
            $ms = $null
            $za = $null
            try {
                $ms = New-Object System.IO.MemoryStream($bytes, $i, ($bytes.Length - $i), $false)
                $za = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Read, $false)
                if ($za.Entries.Count -gt 0) {
                    $zipStart = $i
                    break
                }
            } catch {
                # Not the actual ZIP archive start; continue scanning
            } finally {
                if ($za) { $za.Dispose() }
                if ($ms) { $ms.Dispose() }
            }
        }
    }

    if ($zipStart -lt 0) {
        return [ordered]@{
            is_zipapp = $false
            reason    = "No valid embedded ZIP archive (PK header) found."
        }
    }

    $stubAndShebang = New-Object byte[] $zipStart
    if ($zipStart -gt 0) {
        [System.Array]::Copy($bytes, 0, $stubAndShebang, 0, $zipStart)
    }

    $entries = [ordered]@{}
    $msFinal = New-Object System.IO.MemoryStream($bytes, $zipStart, ($bytes.Length - $zipStart), $false)
    $zaFinal = New-Object System.IO.Compression.ZipArchive($msFinal, [System.IO.Compression.ZipArchiveMode]::Read, $false)
    try {
        foreach ($entry in ($zaFinal.Entries | Sort-Object FullName)) {
            $entryStream = $entry.Open()
            $outMs = New-Object System.IO.MemoryStream
            try {
                $entryStream.CopyTo($outMs)
                $entries[$entry.FullName] = $outMs.ToArray()
            } finally {
                $outMs.Dispose()
                $entryStream.Dispose()
            }
        }
    } finally {
        $zaFinal.Dispose()
        $msFinal.Dispose()
    }

    return [ordered]@{
        is_zipapp        = $true
        zip_offset       = $zipStart
        stub_and_shebang = $stubAndShebang
        stub_sha256      = (Get-BytesSha256Lower -Bytes $stubAndShebang)
        entries          = $entries
    }
}

function Compare-ZipAppLauncher {
    param(
        [Parameter(Mandatory = $true)][string]$UpstreamPath,
        [Parameter(Mandatory = $true)][string]$SignedPath
    )

    $up = Read-ZipAppComponents -FilePath $UpstreamPath
    $sig = Read-ZipAppComponents -FilePath $SignedPath

    if (-not $up.is_zipapp -or -not $sig.is_zipapp) {
        return [ordered]@{
            allowed = $false
            reason  = "Not a zipapp launcher (upstream=$($up.is_zipapp), signed=$($sig.is_zipapp))."
        }
    }

    if (-not (Test-BytesEqual -Left $up.stub_and_shebang -Right $sig.stub_and_shebang)) {
        return [ordered]@{
            allowed = $false
            reason  = "Launcher stub+shebang mismatch: upstream_sha256=$($up.stub_sha256) (len=$($up.stub_and_shebang.Length)) vs signed_sha256=$($sig.stub_sha256) (len=$($sig.stub_and_shebang.Length))."
        }
    }

    $upKeys = @($up.entries.Keys)
    $sigKeys = @($sig.entries.Keys)
    $addedEntries = @($sigKeys | Where-Object { $_ -notin $upKeys })
    $removedEntries = @($upKeys | Where-Object { $_ -notin $sigKeys })
    if ($addedEntries.Count -gt 0 -or $removedEntries.Count -gt 0) {
        return [ordered]@{
            allowed = $false
            reason  = "Launcher ZIP entry list mismatch: added=[$($addedEntries -join ', ')], removed=[$($removedEntries -join ', ')]."
        }
    }

    $hasMainPy = $false
    foreach ($key in $upKeys) {
        if ($key -eq "__main__.py" -or $key -like "*/__main__.py") {
            $hasMainPy = $true
        }
        if (-not (Test-BytesEqual -Left $up.entries[$key] -Right $sig.entries[$key])) {
            $upEntrySha = Get-BytesSha256Lower -Bytes $up.entries[$key]
            $sigEntrySha = Get-BytesSha256Lower -Bytes $sig.entries[$key]
            return [ordered]@{
                allowed = $false
                reason  = "Launcher ZIP entry '$key' content mismatch: upstream=$upEntrySha vs signed=$sigEntrySha."
            }
        }
    }

    if (-not $hasMainPy) {
        return [ordered]@{
            allowed = $false
            reason  = "Launcher ZIP archive does not contain __main__.py."
        }
    }

    return [ordered]@{
        allowed     = $true
        reason      = "Zip-timestamp-only launcher metadata diff: stub+shebang ($($up.stub_sha256)) and all $($upKeys.Count) ZIP entries including __main__.py match upstream byte-for-byte."
        stub_sha256 = $up.stub_sha256
        entry_count = $upKeys.Count
    }
}

if (-not (Test-Path -LiteralPath $SignedMsi)) {
    throw "SignedMsi does not exist: $SignedMsi"
}

$signedMsiResolved = (Resolve-Path -LiteralPath $SignedMsi).Path
$expectedUpstreamSha = $UpstreamSha256.ToLowerInvariant()
$workDir = Join-Path $env:TEMP ("msi-compare-" + [System.Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Force -Path $workDir | Out-Null
    $upstreamMsiPath = Join-Path $workDir "upstream.msi"
    $upstreamExtractDir = Join-Path $workDir "upstream-extracted"
    $signedExtractDir = Join-Path $workDir "signed-extracted"

    Invoke-DownloadWithRetry -Url $UpstreamMsiUrl -DestPath $upstreamMsiPath
    $actualUpstreamSha = Get-FileSha256Lower -Path $upstreamMsiPath
    if ($actualUpstreamSha -ne $expectedUpstreamSha) {
        throw "Upstream MSI SHA-256 mismatch! Expected '$expectedUpstreamSha', got '$actualUpstreamSha'."
    }

    Write-Host "Extracting upstream MSI..."
    Invoke-MsiAdminExtract -MsiPath $upstreamMsiPath -TargetDir $upstreamExtractDir
    Write-Host "Extracting signed MSI..."
    Invoke-MsiAdminExtract -MsiPath $signedMsiResolved -TargetDir $signedExtractDir

    $upstreamFiles = Get-ExtractedInventory -RootDir $upstreamExtractDir
    $signedFiles = Get-ExtractedInventory -RootDir $signedExtractDir

    $addedFiles = @()
    $removedFiles = @()
    $identicalCount = 0
    $allowedDiffs = @()
    $unexpectedDiffs = @()

    foreach ($rel in $signedFiles.Keys) {
        if (-not $upstreamFiles.Contains($rel)) {
            $addedFiles += $rel
        }
    }

    foreach ($rel in $upstreamFiles.Keys) {
        if (-not $signedFiles.Contains($rel)) {
            $removedFiles += $rel
            continue
        }

        $upInfo = $upstreamFiles[$rel]
        $sigInfo = $signedFiles[$rel]
        if ($upInfo.sha256 -eq $sigInfo.sha256) {
            $identicalCount++
            continue
        }

        if ($rel -eq "bin/freefall-windows.exe" -or $rel.EndsWith("/bin/freefall-windows.exe")) {
            $allowedDiffs += [ordered]@{
                path            = $rel
                classification  = "signed_binary"
                reason          = "Expected Authenticode signature diff on bin/freefall-windows.exe."
                upstream_sha256 = $upInfo.sha256
                signed_sha256   = $sigInfo.sha256
            }
            continue
        }

        if ($rel.EndsWith(".exe")) {
            $launcherCheck = Compare-ZipAppLauncher -UpstreamPath $upInfo.full_path -SignedPath $sigInfo.full_path
            if ($launcherCheck.allowed) {
                $allowedDiffs += [ordered]@{
                    path            = $rel
                    classification  = "zip_timestamp_only"
                    reason          = $launcherCheck.reason
                    upstream_sha256 = $upInfo.sha256
                    signed_sha256   = $sigInfo.sha256
                }
                continue
            }
            $unexpectedDiffs += [ordered]@{
                path            = $rel
                reason          = $launcherCheck.reason
                upstream_sha256 = $upInfo.sha256
                signed_sha256   = $sigInfo.sha256
            }
            continue
        }

        $unexpectedDiffs += [ordered]@{
            path            = $rel
            reason          = "Unexpected content modification (upstream=$($upInfo.sha256), signed=$($sigInfo.sha256))."
            upstream_sha256 = $upInfo.sha256
            signed_sha256   = $sigInfo.sha256
        }
    }

    $passed = ($addedFiles.Count -eq 0 -and $removedFiles.Count -eq 0 -and $unexpectedDiffs.Count -eq 0)

    $report = [ordered]@{
        compared_at_utc   = (Get-Date).ToUniversalTime().ToString("o")
        status            = if ($passed) { "PASS" } else { "FAIL" }
        signed_msi        = $signedMsiResolved
        upstream_msi_url  = $UpstreamMsiUrl
        upstream_sha256   = $actualUpstreamSha
        upstream_verified = $true
        counts            = [ordered]@{
            upstream_files   = $upstreamFiles.Count
            signed_files     = $signedFiles.Count
            identical        = $identicalCount
            added            = $addedFiles.Count
            removed          = $removedFiles.Count
            allowed_diffs    = $allowedDiffs.Count
            unexpected_diffs = $unexpectedDiffs.Count
        }
        added_files       = $addedFiles
        removed_files     = $removedFiles
        allowed_diffs     = $allowedDiffs
        unexpected_diffs  = $unexpectedDiffs
    }

    Write-Utf8NoBom -Path $OutJson -Content ($report | ConvertTo-Json -Depth 8)

    if (-not $passed) {
        Write-Host "MSI content comparison FAILED:"
        Write-Host "  Added ($($addedFiles.Count)): $($addedFiles -join ', ')"
        Write-Host "  Removed ($($removedFiles.Count)): $($removedFiles -join ', ')"
        foreach ($ud in $unexpectedDiffs) {
            Write-Host "  Unexpected diff [$($ud.path)]: $($ud.reason)"
        }
        exit 1
    }

    Write-Host "MSI content comparison PASSED: upstream=$($upstreamFiles.Count), signed=$($signedFiles.Count), identical=$identicalCount, allowed_diffs=$($allowedDiffs.Count), added=0, removed=0."
    exit 0
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
