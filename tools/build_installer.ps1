<#
.SYNOPSIS
    Builds the production standalone Windows installer:
    dist\Void-Reverse-Setup-<version>-x64.exe
#>
param(
    [switch]$SkipAppBuild,
    [switch]$Online,
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path "$PSScriptRoot\..").Path
$InstallerDir = Join-Path $Root "installer"
$TargetDir = Join-Path $Root "target"
$DistDir = Join-Path $Root "dist"
$PayloadPath = Join-Path $InstallerDir "payload\bundle.vpkg"

if ([string]::IsNullOrWhiteSpace($Version)) {
    $inPackage = $false
    foreach ($line in Get-Content -LiteralPath (Join-Path $Root "Cargo.toml")) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[([^\]]+)\]') {
            $inPackage = ($Matches[1].Trim() -eq 'package')
            continue
        }
        if ($inPackage -and $trimmed -match '^version\s*=\s*"([^"]+)"') {
            $Version = $Matches[1]
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "Failed to read [package].version from Cargo.toml"
    }
}
$Version = $Version.Trim().TrimStart('v')
$OutExe = Join-Path $DistDir "Void-Reverse-Setup-$Version-x64.exe"

$env:CARGO_TARGET_DIR = $TargetDir
$env:GPUI_FXC_PATH = Join-Path $Root "tools\fxc_shim.exe"

Write-Host "=== [1/6] Verifying assets ===" -ForegroundColor Cyan
foreach ($req in @("assets\app.ico", "assets\app.png", "README.md")) {
    $p = Join-Path $Root $req
    if (-not (Test-Path $p)) {
        throw "Required asset missing: $p"
    }
}

$CargoModeFlag = if ($Online) { "--locked" } else { "--offline" }

if (-not $SkipAppBuild) {
    Write-Host "=== [2/6] Building Void-Reverse release binary ===" -ForegroundColor Cyan
    Push-Location $Root
    try {
        cargo build $CargoModeFlag --release --bin void-reverse
        if ($LASTEXITCODE -ne 0) { throw "void-reverse release build failed" }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "=== [2/6] Using existing release void-reverse.exe ===" -ForegroundColor Cyan
}

$AppExe = Join-Path $TargetDir "release\void-reverse.exe"
if (-not (Test-Path $AppExe)) {
    throw "Release binary not found at $AppExe"
}

Write-Host "=== [3/6] Building native Uninstaller & Payload Packer ===" -ForegroundColor Cyan
cargo build $CargoModeFlag --manifest-path (Join-Path $InstallerDir "Cargo.toml") --release --no-default-features --bin void-reverse-uninstall --bin pack-payload
if ($LASTEXITCODE -ne 0) { throw "uninstaller/packer build failed" }

$UninstExe = Join-Path $TargetDir "release\void-reverse-uninstall.exe"
$PackerExe = Join-Path $TargetDir "release\pack-payload.exe"

Write-Host "=== [4/6] Compressing SHA-256 verified payload bundle ===" -ForegroundColor Cyan
& $PackerExe `
    --out $PayloadPath `
    --file "void-reverse.exe=$AppExe" `
    --file "uninstall.exe=$UninstExe" `
    --file "app.ico=$(Join-Path $Root 'assets\app.ico')" `
    --file "README.md=$(Join-Path $Root 'README.md')"
if ($LASTEXITCODE -ne 0) { throw "pack-payload failed" }

Write-Host "=== [5/6] Building standalone Void-Reverse Setup wizard ===" -ForegroundColor Cyan
cargo build $CargoModeFlag --manifest-path (Join-Path $InstallerDir "Cargo.toml") --release --features gui --bin void-reverse-setup
if ($LASTEXITCODE -ne 0) { throw "void-reverse-setup build failed" }

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$BuiltSetup = Join-Path $TargetDir "release\void-reverse-setup.exe"
Copy-Item -Force $BuiltSetup $OutExe

Write-Host "=== [6/6] Verifying PE import tables (Zero KERNEL32 WakeByAddress*) ===" -ForegroundColor Cyan
$objdump = Get-Command objdump -ErrorAction SilentlyContinue
if ($objdump) {
    foreach ($bin in @($AppExe, $UninstExe, $OutExe)) {
        $dump = & objdump -p $bin 2>$null
        $curDll = ""
        $bad = @()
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
        if ($bad.Count -gt 0) {
            throw "PE import check FAILED on $bin : $($bad -join '; ')"
        }
        Write-Host "  [OK] PE imports clean: $(Split-Path $bin -Leaf)" -ForegroundColor Green
    }
}

$info = Get-Item $OutExe
$sizeMB = [Math]::Round($info.Length / 1MB, 2)
Write-Host ""
Write-Host "SUCCESS: Production installer built -> $OutExe ($sizeMB MB)" -ForegroundColor Green
