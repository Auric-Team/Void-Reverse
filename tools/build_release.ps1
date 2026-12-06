<#
.SYNOPSIS
    Production release builder for Void-Reverse (Velopack + Portable ZIP + SHA256SUMS).
.DESCRIPTION
    Builds void-reverse.exe, audits PE imports for Windows compatibility, packs Velopack
    artifacts (releases.<channel>.json, RELEASES, full/delta .nupkg, Setup.exe, Portable.zip)
    when vpk is available, produces the standalone Void-Reverse-<ver>-x64-portable.zip,
    generates SHA256SUMS.txt, and optionally publishes to GitHub Releases via gh CLI.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Channel = "win",
    [string]$OutputDir = "",
    [string]$RepoUrl = "https://github.com/Auric-Team/Void-Reverse",
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$SkipVelopack,
    [switch]$RequireVelopack,
    [switch]$DownloadPriorFromGitHub,
    [switch]$UploadGitHub,
    [switch]$Prerelease,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CargoTomlPath = Join-Path $Root "Cargo.toml"
$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root "target" }
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $Root "dist\release"
} elseif (-not [System.IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir = Join-Path $Root $OutputDir
}

function Get-CargoPackageVersion {
    param([Parameter(Mandatory)][string]$ManifestPath)
    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        throw "Cargo.toml not found at $ManifestPath"
    }
    $inPackage = $false
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[([^\]]+)\]') {
            $inPackage = ($Matches[1].Trim() -eq 'package')
            continue
        }
        if ($inPackage -and $trimmed -match '^version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    throw "Failed to locate [package].version in $ManifestPath"
}

function Resolve-VpkExecutable {
    $cmd = Get-Command vpk -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $dotnetTool = Join-Path $env:USERPROFILE ".dotnet\tools\vpk.exe"
    if (Test-Path -LiteralPath $dotnetTool) { return $dotnetTool }
    return $null
}

function Read-AsciiZString {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    if ($Offset -lt 0 -or $Offset -ge $Bytes.Length) { return "" }
    $end = $Offset
    while ($end -lt $Bytes.Length -and $Bytes[$end] -ne 0) {
        $end++
    }
    return [System.Text.Encoding]::ASCII.GetString($Bytes, $Offset, $end - $Offset)
}

function Test-PeImportsNative {
    param([Parameter(Mandatory)][string]$BinaryPath)
    $bytes = [System.IO.File]::ReadAllBytes($BinaryPath)
    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Not a valid MZ executable: $BinaryPath"
    }
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOff -lt 0 -or ($peOff + 24) -gt $bytes.Length) {
        throw "Invalid PE header offset in $BinaryPath"
    }
    if ($bytes[$peOff] -ne 0x50 -or $bytes[$peOff + 1] -ne 0x45 -or $bytes[$peOff + 2] -ne 0 -or $bytes[$peOff + 3] -ne 0) {
        throw "Invalid PE signature in $BinaryPath"
    }

    $numSections = [BitConverter]::ToUInt16($bytes, $peOff + 6)
    $optSize = [BitConverter]::ToUInt16($bytes, $peOff + 20)
    $optOff = $peOff + 24
    $magic = [BitConverter]::ToUInt16($bytes, $optOff)
    $isPe32Plus = ($magic -eq 0x20B)
    if (-not $isPe32Plus -and $magic -ne 0x10B) {
        throw "Unsupported PE optional header magic 0x$($magic.ToString('X')) in $BinaryPath"
    }

    $ddOff = $optOff + $(if ($isPe32Plus) { 112 } else { 96 })
    $importRva = [BitConverter]::ToUInt32($bytes, $ddOff + 8)
    if ($importRva -eq 0) {
        return @()
    }

    $secTableOff = $optOff + $optSize
    $sections = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $secTableOff + ($i * 40)
        $vSize = [BitConverter]::ToUInt32($bytes, $s + 8)
        $vAddr = [BitConverter]::ToUInt32($bytes, $s + 12)
        $rSize = [BitConverter]::ToUInt32($bytes, $s + 16)
        $rPtr = [BitConverter]::ToUInt32($bytes, $s + 20)
        $span = [Math]::Max([uint64]$vSize, [uint64]$rSize)
        $sections.Add([PSCustomObject]@{
            VirtualAddress = [uint64]$vAddr
            Span           = $span
            RawPtr         = [uint64]$rPtr
        })
    }

    $rvaToOff = {
        param([uint64]$Rva)
        foreach ($sec in $sections) {
            if ($Rva -ge $sec.VirtualAddress -and $Rva -lt ($sec.VirtualAddress + $sec.Span)) {
                return [int]($sec.RawPtr + ($Rva - $sec.VirtualAddress))
            }
        }
        return -1
    }

    $violations = New-Object System.Collections.Generic.List[string]
    $descOff = & $rvaToOff ([uint64]$importRva)
    if ($descOff -lt 0) {
        throw "Failed to map Import Directory RVA 0x$($importRva.ToString('X')) in $BinaryPath"
    }

    while (($descOff + 20) -le $bytes.Length) {
        $origFirstThunk = [BitConverter]::ToUInt32($bytes, $descOff)
        $nameRva = [BitConverter]::ToUInt32($bytes, $descOff + 12)
        $firstThunk = [BitConverter]::ToUInt32($bytes, $descOff + 16)
        if ($origFirstThunk -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) {
            break
        }
        $nameOff = & $rvaToOff ([uint64]$nameRva)
        $dllName = if ($nameOff -ge 0) { Read-AsciiZString -Bytes $bytes -Offset $nameOff } else { "" }
        if ($dllName -match '\.dll\.dll$') {
            $violations.Add("malformed DLL name $dllName")
        }

        if ($dllName -ieq "KERNEL32.dll") {
            $thunkRva = if ($origFirstThunk -ne 0) { $origFirstThunk } else { $firstThunk }
            $thunkOff = & $rvaToOff ([uint64]$thunkRva)
            $stride = if ($isPe32Plus) { 8 } else { 4 }
            $ordMask64 = [Convert]::ToUInt64("8000000000000000", 16)
            $ordMask32 = [Convert]::ToUInt32("80000000", 16)
            while ($thunkOff -ge 0 -and ($thunkOff + $stride) -le $bytes.Length) {
                if ($isPe32Plus) {
                    $val = [BitConverter]::ToUInt64($bytes, $thunkOff)
                    if ($val -eq 0) { break }
                    $isOrdinal = (($val -band $ordMask64) -ne 0)
                    $hintRva = [uint64]($val -band [uint64]0x7FFFFFFF)
                } else {
                    $val32 = [BitConverter]::ToUInt32($bytes, $thunkOff)
                    if ($val32 -eq 0) { break }
                    $isOrdinal = (($val32 -band $ordMask32) -ne 0)
                    $hintRva = [uint64]($val32 -band [uint32]0x7FFFFFFF)
                }
                if (-not $isOrdinal) {
                    $hintOff = & $rvaToOff $hintRva
                    if ($hintOff -ge 0 -and ($hintOff + 2) -lt $bytes.Length) {
                        $fnName = Read-AsciiZString -Bytes $bytes -Offset ($hintOff + 2)
                        if ($fnName -match 'WakeByAddress|WaitOnAddress') {
                            $violations.Add("$dllName -> $fnName")
                        }
                    }
                }
                $thunkOff += $stride
            }
        }
        $descOff += 20
    }

    return $violations.ToArray()
}

function Assert-CleanPeImports {
    param([Parameter(Mandatory)][string]$BinaryPath)
    if (-not (Test-Path -LiteralPath $BinaryPath)) {
        throw "Binary missing for PE import audit: $BinaryPath"
    }

    $bad = @()
    $toolName = "native PE parser"
    $objdump = Get-Command objdump -ErrorAction SilentlyContinue
    if (-not $objdump) {
        $objdump = Get-Command llvm-objdump -ErrorAction SilentlyContinue
    }

    if ($objdump) {
        $toolName = $objdump.Name
        $dump = & $objdump.Source -p $BinaryPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $dump) {
            $curDll = ""
            foreach ($line in $dump) {
                if ($line -match 'DLL Name:\s*(\S+)') {
                    $curDll = $Matches[1]
                    if ($curDll -match '\.dll\.dll$') {
                        $bad += "malformed DLL name $curDll"
                    }
                } elseif ($line -match 'WakeByAddress|WaitOnAddress') {
                    if ($curDll -ieq "KERNEL32.dll") {
                        $bad += "$curDll -> $($line.Trim())"
                    }
                }
            }
        } else {
            $toolName = "native PE parser (fallback)"
            $bad = @(Test-PeImportsNative -BinaryPath $BinaryPath)
        }
    } else {
        $bad = @(Test-PeImportsNative -BinaryPath $BinaryPath)
    }

    if ($bad.Count -gt 0) {
        throw "PE import hygiene check FAILED on $BinaryPath ($toolName): $($bad -join '; ')"
    }
    Write-Host "  [OK] PE imports clean ($(Split-Path $BinaryPath -Leaf) via $toolName)" -ForegroundColor Green
}

function New-StandardPortableZip {
    param(
        [Parameter(Mandatory)][string]$ZipPath,
        [Parameter(Mandatory)][hashtable]$Entries
    )
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    if (Test-Path -LiteralPath $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }
    $archive = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($entryName in ($Entries.Keys | Sort-Object)) {
            $src = $Entries[$entryName]
            if (-not (Test-Path -LiteralPath $src)) {
                throw "Missing file for portable zip entry '$entryName': $src"
            }
            $normalizedName = $entryName.Replace('\', '/').TrimStart('/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive,
                $src,
                $normalizedName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    } finally {
        $archive.Dispose()
    }

    # Verify archive readability and entry integrity
    $verify = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $found = @($verify.Entries | ForEach-Object { $_.FullName })
        foreach ($expected in ($Entries.Keys | ForEach-Object { $_.Replace('\', '/').TrimStart('/') })) {
            if ($found -notcontains $expected) {
                throw "Portable zip verification failed: missing entry '$expected' in $ZipPath"
            }
        }
        foreach ($entry in $verify.Entries) {
            if ($entry.FullName -match '(^/|\\|\.\.)') {
                throw "Portable zip verification failed: unsafe entry name '$($entry.FullName)'"
            }
            if ($entry.Length -le 0) {
                throw "Portable zip verification failed: zero-byte entry '$($entry.FullName)'"
            }
        }
    } finally {
        $verify.Dispose()
    }
}

function Write-Sha256Sums {
    param([Parameter(Mandatory)][string]$Directory)
    $files = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name)
    if ($files.Count -eq 0) {
        throw "No release artifacts found in $Directory to checksum"
    }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($f in $files) {
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines.Add("$hash  $($f.Name)")
    }
    $sumsPath = Join-Path $Directory "SHA256SUMS.txt"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($sumsPath, (($lines -join "`n") + "`n"), $utf8NoBom)
    return $sumsPath
}

$CargoVersion = Get-CargoPackageVersion -ManifestPath $CargoTomlPath
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = $CargoVersion
}
$Version = $Version.Trim().TrimStart('v')
if ($Version -notmatch '^(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.-]+))?$') {
    throw "Invalid SemVer version '$Version'. Expected MAJOR.MINOR.PATCH[-prerelease] (no +build metadata)."
}
$IsPrerelease = $Prerelease.IsPresent -or ($Version -match '-')
$TagName = "v$Version"

if ($Channel -notmatch '^[A-Za-z0-9._-]+$') {
    throw "Invalid channel name '$Channel'."
}

$RequiredAssets = @("Cargo.toml", "assets\app.ico", "assets\app.png", "README.md", "tools\fxc_shim.exe")
foreach ($rel in $RequiredAssets) {
    $abs = Join-Path $Root $rel
    if (-not (Test-Path -LiteralPath $abs)) {
        throw "Required release input missing: $abs"
    }
}

$VpkExe = Resolve-VpkExecutable
$GhCmd = Get-Command gh -ErrorAction SilentlyContinue
$ObjdumpCmd = Get-Command objdump -ErrorAction SilentlyContinue
$CargoCmd = Get-Command cargo -ErrorAction SilentlyContinue

Write-Host "=== Void-Reverse Release Plan ===" -ForegroundColor Cyan
Write-Host "  Version       : $Version (Cargo.toml: $CargoVersion, Tag: $TagName)"
Write-Host "  Pre-release   : $IsPrerelease"
Write-Host "  Channel       : $Channel"
Write-Host "  Repo URL      : $RepoUrl"
Write-Host "  Output Dir    : $OutputDir"
Write-Host "  Tools         : cargo=$(if ($CargoCmd) {'ok'} else {'missing'}), vpk=$(if ($VpkExe) {'ok'} else {'missing'}), objdump=$(if ($ObjdumpCmd) {'ok'} else {'native-pe-fallback'}), gh=$(if ($GhCmd) {'ok'} else {'missing'})"

$ExpectedArtifacts = @(
    "Void-Reverse-$Version-x64-portable.zip",
    "SHA256SUMS.txt"
)
if (-not $SkipVelopack) {
    $ExpectedArtifacts = @(
        "releases.$Channel.json",
        "RELEASES (optional legacy feed)",
        "VoidReverse-$Version-full.nupkg",
        "VoidReverse-$Version-delta.nupkg (if prior release exists)",
        "VoidReverse-$Channel-Setup.exe (or VoidReverse-Setup.exe)",
        "VoidReverse-$Channel-Portable.zip (or VoidReverse-Portable.zip)"
    ) + $ExpectedArtifacts
}

if ($DryRun) {
    Write-Host "  Artifacts     :" -ForegroundColor Cyan
    foreach ($a in $ExpectedArtifacts) {
        Write-Host "    - $a"
    }
    Write-Host "[DRY-RUN] Validation succeeded; no build or file writes performed." -ForegroundColor Green
    exit 0
}

$env:CARGO_TARGET_DIR = $TargetDir
$env:GPUI_FXC_PATH = Join-Path $Root "tools\fxc_shim.exe"
$env:VOID_REVERSE_DISABLE_AUTO_UPDATE = "1"

if (-not $SkipTests) {
    Write-Host "=== [1/6] Running test suite ===" -ForegroundColor Cyan
    Push-Location $Root
    try {
        cargo test --locked
        if ($LASTEXITCODE -ne 0) { throw "cargo test failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "=== [1/6] Skipping test suite (-SkipTests) ===" -ForegroundColor DarkYellow
}

if (-not $SkipBuild) {
    Write-Host "=== [2/6] Building release binary ===" -ForegroundColor Cyan
    Push-Location $Root
    try {
        cargo build --release --locked --bin void-reverse
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "=== [2/6] Using existing release binary (-SkipBuild) ===" -ForegroundColor DarkYellow
}

$AppExe = Join-Path $TargetDir "release\void-reverse.exe"
if (-not (Test-Path -LiteralPath $AppExe)) {
    throw "Release binary not found at $AppExe"
}

Write-Host "=== [3/6] Auditing PE import table ===" -ForegroundColor Cyan
Assert-CleanPeImports -BinaryPath $AppExe

if (Test-Path -LiteralPath $OutputDir) {
    Remove-Item -LiteralPath $OutputDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$TempWorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("void-reverse-release-" + [Guid]::NewGuid().ToString("N"))
$StageDir = Join-Path $TempWorkRoot "stage"
$VpkWorkDir = Join-Path $TempWorkRoot "vpk-work"
New-Item -ItemType Directory -Force -Path $StageDir, $VpkWorkDir | Out-Null

try {
    Copy-Item -LiteralPath $AppExe -Destination (Join-Path $StageDir "void-reverse.exe") -Force
    Copy-Item -LiteralPath (Join-Path $Root "README.md") -Destination (Join-Path $StageDir "README.md") -Force

    Write-Host "=== [4/6] Packing Velopack release artifacts ===" -ForegroundColor Cyan
    if ($SkipVelopack) {
        Write-Host "  [SKIP] Velopack packaging disabled (-SkipVelopack)." -ForegroundColor DarkYellow
    } elseif (-not $VpkExe) {
        $hint = "vpk CLI not found. Install .NET 8 SDK and run: dotnet tool install -g vpk"
        if ($RequireVelopack) {
            throw $hint
        }
        Write-Warning "$hint -- continuing with standalone portable ZIP + SHA256SUMS.txt."
    } else {
        $ghToken = if ($env:GH_TOKEN) { $env:GH_TOKEN } elseif ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } else { "" }
        if ($DownloadPriorFromGitHub -or $UploadGitHub) {
            Write-Host "  Fetching prior Velopack release history for delta generation..."
            $dlArgs = @(
                "download", "github",
                "--repoUrl", $RepoUrl,
                "--channel", $Channel,
                "--outputDir", $VpkWorkDir
            )
            if (-not [string]::IsNullOrWhiteSpace($ghToken)) {
                $dlArgs += @("--token", $ghToken)
            }
            if ($IsPrerelease) {
                $dlArgs += "--pre"
            }
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            & $VpkExe @dlArgs
            $dlCode = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($dlCode -ne 0) {
                Write-Warning "No prior Velopack release feed found (exit $dlCode); generating full package without delta."
            }
        }

        $packArgs = @(
            "pack",
            "--packId", "VoidReverse",
            "--packVersion", $Version,
            "--packDir", $StageDir,
            "--mainExe", "void-reverse.exe",
            "--packTitle", "Void-Reverse",
            "--packAuthors", "Auric-Team",
            "--icon", (Join-Path $Root "assets\app.ico"),
            "--channel", $Channel,
            "--runtime", "win-x64",
            "--outputDir", $VpkWorkDir
        )
        & $VpkExe @packArgs
        if ($LASTEXITCODE -ne 0) {
            throw "vpk pack failed with exit code $LASTEXITCODE"
        }

        # Copy ONLY current release Velopack artifacts (never re-upload historical .nupkgs downloaded for deltas)
        $escapedVer = [regex]::Escape($Version)
        $escapedChan = [regex]::Escape($Channel)
        $nupkgPattern = "^VoidReverse-$escapedVer(-$escapedChan)?-(full|delta)\.nupkg$"
        $bundlePattern = "^VoidReverse(-$escapedChan)?-(Setup\.exe|Portable\.zip)$"

        $vpkCopies = New-Object System.Collections.Generic.List[string]
        foreach ($exactName in @(
            "releases.$Channel.json",
            "RELEASES",
            "RELEASES-$Channel"
        )) {
            $src = Join-Path $VpkWorkDir $exactName
            if (Test-Path -LiteralPath $src) {
                Copy-Item -LiteralPath $src -Destination (Join-Path $OutputDir $exactName) -Force
                $vpkCopies.Add($exactName)
            }
        }
        foreach ($f in (Get-ChildItem -LiteralPath $VpkWorkDir -File | Sort-Object Name)) {
            if ($f.Name -match $nupkgPattern -or $f.Name -match $bundlePattern) {
                Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $OutputDir $f.Name) -Force
                $vpkCopies.Add($f.Name)
            }
        }

        $stagedFiles = @(Get-ChildItem -LiteralPath $OutputDir -File)
        $requiredFeed = Join-Path $OutputDir "releases.$Channel.json"
        $hasFullNupkg = @($stagedFiles | Where-Object { $_.Name -match "^VoidReverse-$escapedVer(-$escapedChan)?-full\.nupkg$" }).Count -gt 0
        $hasSetupExe = @($stagedFiles | Where-Object { $_.Name -match "^VoidReverse(-$escapedChan)?-Setup\.exe$" }).Count -gt 0
        $hasPortableZip = @($stagedFiles | Where-Object { $_.Name -match "^VoidReverse(-$escapedChan)?-Portable\.zip$" }).Count -gt 0
        if (-not (Test-Path -LiteralPath $requiredFeed) -or -not $hasFullNupkg) {
            throw "vpk pack did not produce expected releases.$Channel.json and VoidReverse-$Version-full.nupkg"
        }
        if (-not $hasSetupExe -or -not $hasPortableZip) {
            throw "vpk pack did not produce expected Setup.exe / Portable.zip for channel '$Channel' (staged: $($vpkCopies -join ', '))"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $OutputDir "RELEASES")) -and -not (Test-Path -LiteralPath (Join-Path $OutputDir "RELEASES-$Channel"))) {
            Write-Host "  [INFO] Legacy Squirrel RELEASES index not emitted by vpk; releases.$Channel.json is present." -ForegroundColor DarkYellow
        }
        Write-Host "  [OK] Velopack artifacts staged: $($vpkCopies -join ', ')" -ForegroundColor Green
    }

    Write-Host "=== [5/6] Building standalone portable ZIP & SHA256SUMS.txt ===" -ForegroundColor Cyan
    $PortableZipPath = Join-Path $OutputDir "Void-Reverse-$Version-x64-portable.zip"
    New-StandardPortableZip -ZipPath $PortableZipPath -Entries @{
        "void-reverse.exe" = (Join-Path $StageDir "void-reverse.exe")
        "README.md"        = (Join-Path $StageDir "README.md")
    }
    Write-Host "  [OK] Portable ZIP verified: $(Split-Path $PortableZipPath -Leaf)" -ForegroundColor Green

    $SumsPath = Write-Sha256Sums -Directory $OutputDir
    Write-Host "  [OK] Checksums written: $SumsPath" -ForegroundColor Green

    Write-Host "=== [6/6] Publishing / Summary ===" -ForegroundColor Cyan
    $finalAssets = @(Get-ChildItem -LiteralPath $OutputDir -File | Sort-Object Name)
    foreach ($asset in $finalAssets) {
        $mb = [Math]::Round($asset.Length / 1MB, 2)
        Write-Host ("  - {0,-44} {1,7} MB" -f $asset.Name, $mb)
    }

    if ($UploadGitHub) {
        if (-not $GhCmd) {
            throw "GitHub CLI (gh) is required for -UploadGitHub. Install from https://cli.github.com/"
        }
        $repoSlug = $RepoUrl -replace '^https?://github\.com/', '' -replace '\.git$', '' -replace '/$', ''
        $assetPaths = @($finalAssets | ForEach-Object { $_.FullName })
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $GhCmd.Source release view $TagName --repo $repoSlug *> $null
        $exists = ($LASTEXITCODE -eq 0)
        $ErrorActionPreference = $prevEap

        if ($exists) {
            Write-Host "  Updating existing GitHub Release $TagName in $repoSlug..."
            & $GhCmd.Source release upload $TagName @assetPaths --repo $repoSlug --clobber
            if ($LASTEXITCODE -ne 0) { throw "gh release upload failed with exit code $LASTEXITCODE" }
        } else {
            Write-Host "  Creating GitHub Release $TagName in $repoSlug (prerelease=$IsPrerelease)..."
            $createArgs = @(
                "release", "create", $TagName
            ) + $assetPaths + @(
                "--repo", $repoSlug,
                "--title", "Void-Reverse $TagName",
                "--generate-notes"
            )
            if ($IsPrerelease) {
                $createArgs += "--prerelease"
            }
            & $GhCmd.Source @createArgs
            if ($LASTEXITCODE -ne 0) { throw "gh release create failed with exit code $LASTEXITCODE" }
        }
        Write-Host "  [OK] Published GitHub Release $TagName" -ForegroundColor Green
    }
} finally {
    if (Test-Path -LiteralPath $TempWorkRoot) {
        Remove-Item -LiteralPath $TempWorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "SUCCESS: Release artifacts ready in $OutputDir" -ForegroundColor Green
