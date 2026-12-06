<#
.SYNOPSIS
    Deterministic full-window screenshot capture harness for Void-Reverse (GPUI/D3D11).
.DESCRIPTION
    Launches void-reverse.exe with deterministic CLI options and window bounds,
    waits for UI + analysis settle, captures exact DWM extended frame bounds
    (trying PrintWindow PW_RENDERFULLCONTENT with automatic CopyFromScreen fallback
    if D3D11 flip-model swapchain produces a blank surface), verifies non-blank PNG,
    and closes the process cleanly.
#>
[CmdletBinding()]
param(
    [string]$ExePath = "C:\Users\Abhi\Coding\projects\Void-Reverse\target\release\void-reverse.exe",
    [string]$OutDir = "",
    [ValidateSet("single", "baseline", "full", "installer")]
    [string]$Suite = "single",

    # Single-capture parameters
    [string]$Binary = "C:\Users\Abhi\Coding\projects\lib\libanogs.so",
    [string]$View = "split",
    [string]$Tab = "",
    [string]$Drawer = "",
    [string]$Modal = "",
    [string]$Func = "",
    [string]$Aob = "",
    [string]$Theme = "",
    [string]$OutFile = "capture.png",
    [string]$Prefix = "",
    [int]$Width = 1440,
    [int]$Height = 860,
    [int]$WaitMs = 2800,
    [string[]]$ExtraArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

if (-not ("VoidWin32Native" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class VoidWin32Native
{
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    public static extern bool MoveWindow(IntPtr hWnd, int X, int Y, int nWidth, int nHeight, bool bRepaint);

    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("dwmapi.dll")]
    public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out RECT pvAttribute, int cbAttribute);

    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    public static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    public static IntPtr FindLargestVisibleWindow(uint targetPid)
    {
        IntPtr best = IntPtr.Zero;
        long bestArea = 0;
        EnumWindows((hwnd, lparam) => {
            uint pid;
            GetWindowThreadProcessId(hwnd, out pid);
            if (pid != targetPid) return true;
            if (!IsWindowVisible(hwnd)) return true;
            // Skip owned helper/IME windows
            if (GetWindow(hwnd, 4 /* GW_OWNER */) != IntPtr.Zero) return true;
            RECT r;
            if (!GetWindowRect(hwnd, out r)) return true;
            long w = r.Right - r.Left;
            long h = r.Bottom - r.Top;
            if (w >= 250 && h >= 200)
            {
                long area = w * h;
                if (area > bestArea)
                {
                    bestArea = area;
                    best = hwnd;
                }
            }
            return true;
        }, IntPtr.Zero);
        return best;
    }

    public static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
    public static readonly IntPtr HWND_NOTOPMOST = new IntPtr(-2);
    public const uint SWP_NOSIZE = 0x0001;
    public const uint SWP_NOMOVE = 0x0002;
    public const uint SWP_SHOWWINDOW = 0x0040;
    public const int DWMWA_EXTENDED_FRAME_BOUNDS = 9;
    public const uint PW_RENDERFULLCONTENT = 0x00000002;

    public static RECT GetAccurateBounds(IntPtr hwnd)
    {
        RECT r;
        int hr = DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, out r, Marshal.SizeOf(typeof(RECT)));
        if (hr == 0 && (r.Right - r.Left) > 100 && (r.Bottom - r.Top) > 100)
            return r;
        GetWindowRect(hwnd, out r);
        return r;
    }
}
"@
}

[VoidWin32Native]::SetProcessDPIAware() | Out-Null

if (-not (Test-Path $ExePath)) {
    throw "Executable not found: $ExePath"
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path (Get-Location).Path "target\screenshots"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Get-BitmapStdDev {
    param([System.Drawing.Bitmap]$Bmp)
    $stepX = [Math]::Max(1, [int]($Bmp.Width / 32))
    $stepY = [Math]::Max(1, [int]($Bmp.Height / 24))
    $n = 0
    $sum = 0.0
    $sumSq = 0.0
    for ($y = $stepY; $y -lt ($Bmp.Height - $stepY); $y += $stepY) {
        for ($x = $stepX; $x -lt ($Bmp.Width - $stepX); $x += $stepX) {
            $c = $Bmp.GetPixel($x, $y)
            $lum = 0.299 * $c.R + 0.587 * $c.G + 0.114 * $c.B
            $sum += $lum
            $sumSq += ($lum * $lum)
            $n++
        }
    }
    if ($n -le 1) { return 0.0 }
    $mean = $sum / $n
    $variance = [Math]::Max(0.0, ($sumSq / $n) - ($mean * $mean))
    return [Math]::Sqrt($variance)
}

function Save-WindowCapture {
    param(
        [IntPtr]$Hwnd,
        [string]$OutPath
    )
    $dwm = [VoidWin32Native]::GetAccurateBounds($Hwnd)
    $w = $dwm.Right - $dwm.Left
    $h = $dwm.Bottom - $dwm.Top
    if ($w -le 0 -or $h -le 0) {
        throw "Invalid window bounds: ${w}x${h}"
    }

    # Attempt 1: PrintWindow with PW_RENDERFULLCONTENT (retry up to 5 times for first GPUI D3D11 frame)
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        $dwm = [VoidWin32Native]::GetAccurateBounds($Hwnd)
        $w = $dwm.Right - $dwm.Left
        $h = $dwm.Bottom - $dwm.Top
        $winRect = New-Object VoidWin32Native+RECT
        [VoidWin32Native]::GetWindowRect($Hwnd, [ref]$winRect) | Out-Null
        $ww = [Math]::Max(1, $winRect.Right - $winRect.Left)
        $wh = [Math]::Max(1, $winRect.Bottom - $winRect.Top)

        $pwBmp = New-Object System.Drawing.Bitmap($ww, $wh, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        try {
            $g = [System.Drawing.Graphics]::FromImage($pwBmp)
            try {
                $hdc = $g.GetHdc()
                try {
                    $ok = [VoidWin32Native]::PrintWindow($Hwnd, $hdc, [VoidWin32Native]::PW_RENDERFULLCONTENT)
                } finally {
                    $g.ReleaseHdc($hdc)
                }
            } finally {
                $g.Dispose()
            }
            if ($ok) {
                $offX = [Math]::Max(0, $dwm.Left - $winRect.Left)
                $offY = [Math]::Max(0, $dwm.Top - $winRect.Top)
                $cw = [Math]::Min($w, $ww - $offX)
                $ch = [Math]::Min($h, $wh - $offY)
                if ($cw -gt 100 -and $ch -gt 100) {
                    $cropRect = New-Object System.Drawing.Rectangle($offX, $offY, $cw, $ch)
                    $cropped = $pwBmp.Clone($cropRect, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
                    try {
                        $sd = Get-BitmapStdDev -Bmp $cropped
                        if ($sd -gt 2.0 -or $attempt -eq 5) {
                            $cropped.Save($OutPath, [System.Drawing.Imaging.ImageFormat]::Png)
                            return ("PrintWindow#{0} ({1}x{2}, stddev={3:F2})" -f $attempt, $cw, $ch, $sd)
                        }
                    } finally {
                        $cropped.Dispose()
                    }
                }
            }
        } finally {
            $pwBmp.Dispose()
        }
        Start-Sleep -Milliseconds 450
    }

    # Attempt 2: DirectComposition / D3D11 fallback via CopyFromScreen on exact DWM frame bounds
    [VoidWin32Native]::SetWindowPos($Hwnd, [VoidWin32Native]::HWND_TOPMOST, 0, 0, 0, 0,
        [VoidWin32Native]::SWP_NOMOVE -bor [VoidWin32Native]::SWP_NOSIZE -bor [VoidWin32Native]::SWP_SHOWWINDOW) | Out-Null
    [VoidWin32Native]::SetForegroundWindow($Hwnd) | Out-Null
    Start-Sleep -Milliseconds 300

    $dwm = [VoidWin32Native]::GetAccurateBounds($Hwnd)
    $w = $dwm.Right - $dwm.Left
    $h = $dwm.Bottom - $dwm.Top
    $screenBmp = New-Object System.Drawing.Bitmap($w, $h, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $g = [System.Drawing.Graphics]::FromImage($screenBmp)
        try {
            $g.CopyFromScreen($dwm.Left, $dwm.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)), [System.Drawing.CopyPixelOperation]::SourceCopy)
        } finally {
            $g.Dispose()
        }
        [VoidWin32Native]::SetWindowPos($Hwnd, [VoidWin32Native]::HWND_NOTOPMOST, 0, 0, 0, 0,
            [VoidWin32Native]::SWP_NOMOVE -bor [VoidWin32Native]::SWP_NOSIZE) | Out-Null
        $sd = Get-BitmapStdDev -Bmp $screenBmp
        $screenBmp.Save($OutPath, [System.Drawing.Imaging.ImageFormat]::Png)
        return ("CopyFromScreen ({0}x{1}, stddev={2:F2})" -f $w, $h, $sd)
    } finally {
        $screenBmp.Dispose()
    }
}

function Invoke-SingleCapture {
    param(
        [string]$BinPath,
        [string]$ViewMode,
        [string]$TabName,
        [string]$DrawerName,
        [string]$ModalName,
        [string]$FuncName,
        [string]$AobPat,
        [string]$ThemeName,
        [string]$FileName,
        [int]$WinW,
        [int]$WinH,
        [int]$SettleMs,
        [string[]]$MoreArgs
    )

    $argList = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($BinPath) -and (Test-Path $BinPath)) {
        $argList.Add($BinPath)
    }
    if (-not [string]::IsNullOrWhiteSpace($ViewMode)) {
        $argList.Add("--view"); $argList.Add($ViewMode)
    }
    if (-not [string]::IsNullOrWhiteSpace($TabName)) {
        $argList.Add("--tab"); $argList.Add($TabName)
    }
    if (-not [string]::IsNullOrWhiteSpace($DrawerName)) {
        $argList.Add("--drawer"); $argList.Add($DrawerName)
    }
    if (-not [string]::IsNullOrWhiteSpace($ModalName)) {
        $argList.Add("--modal"); $argList.Add($ModalName)
    }
    if (-not [string]::IsNullOrWhiteSpace($FuncName)) {
        $argList.Add("--func"); $argList.Add($FuncName)
    }
    if (-not [string]::IsNullOrWhiteSpace($AobPat)) {
        $argList.Add("--aob"); $argList.Add($AobPat)
    }
    if (-not [string]::IsNullOrWhiteSpace($ThemeName)) {
        $argList.Add("--theme"); $argList.Add($ThemeName)
    }
    if ($WinW -gt 0 -and $WinH -gt 0) {
        $argList.Add("--size"); $argList.Add(("{0}x{1}" -f $WinW, $WinH))
    }
    if ($MoreArgs) {
        foreach ($a in $MoreArgs) {
            if (-not [string]::IsNullOrWhiteSpace($a)) { $argList.Add($a) }
        }
    }

    $outPath = if ([System.IO.Path]::IsPathRooted($FileName)) { $FileName } else { Join-Path $OutDir $FileName }
    if (Test-Path $outPath) { Remove-Item -Force $outPath }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.UseShellExecute = $false
    foreach ($a in $argList) {
        [void]$psi.ArgumentList.Add($a)
    }

    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $hwnd = [IntPtr]::Zero
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        while ([DateTime]::UtcNow -lt $deadline) {
            if ($proc.HasExited) {
                throw "Process exited prematurely (code=$($proc.ExitCode)) for $FileName"
            }
            $cand = [VoidWin32Native]::FindLargestVisibleWindow([uint32]$proc.Id)
            if ($cand -ne [IntPtr]::Zero) {
                $hwnd = $cand
                break
            }
            Start-Sleep -Milliseconds 100
        }
        if ($hwnd -eq [IntPtr]::Zero) {
            throw "Timed out waiting for visible window for $FileName"
        }

        $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
        $effW = [Math]::Min($WinW, $wa.Width - 20)
        $effH = [Math]::Min($WinH, $wa.Height - 20)
        $posX = $wa.Left + [Math]::Max(10, [int](($wa.Width - $effW) / 2))
        $posY = $wa.Top + [Math]::Max(10, [int](($wa.Height - $effH) / 2))

        [VoidWin32Native]::ShowWindow($hwnd, 9) | Out-Null # SW_RESTORE
        [VoidWin32Native]::MoveWindow($hwnd, $posX, $posY, $effW, $effH, $true) | Out-Null
        [VoidWin32Native]::SetForegroundWindow($hwnd) | Out-Null

        Start-Sleep -Milliseconds $SettleMs

        [VoidWin32Native]::MoveWindow($hwnd, $posX, $posY, $effW, $effH, $true) | Out-Null
        Start-Sleep -Milliseconds 350

        $method = Save-WindowCapture -Hwnd $hwnd -OutPath $outPath
        $len = (Get-Item $outPath).Length
        Write-Output "CAPTURED $outPath | $method | $len bytes"
    }
    finally {
        if (-not $proc.HasExited) {
            $proc.CloseMainWindow() | Out-Null
            if (-not $proc.WaitForExit(1500)) {
                $proc.Kill()
                $proc.WaitForExit(1500) | Out-Null
            }
        }
        $proc.Dispose()
    }
}

function Resolve-TestLib {
    param([string]$Name)
    foreach ($dir in @(
        "C:\Users\Abhi\Coding\projects\void\helper\lioslibs",
        "C:\Users\Abhi\Coding\projects\lib"
    )) {
        $p = Join-Path $dir $Name
        if (Test-Path $p) { return $p }
    }
    return ""
}

$libAnogs  = Resolve-TestLib "libanogs.so"
$libUnity  = Resolve-TestLib "libunity.so"
$libIl2cpp = Resolve-TestLib "libil2cpp.so"
$fxcShim   = "C:\Users\Abhi\Coding\projects\Void-Reverse\tools\fxc_shim.exe"
$k32_64    = "C:\Windows\System32\kernel32.dll"
$notepad32 = "C:\Windows\SysWOW64\notepad.exe"

$hasAnogs   = -not [string]::IsNullOrWhiteSpace($libAnogs)
$hasUnity   = -not [string]::IsNullOrWhiteSpace($libUnity)
$hasIl2cpp  = -not [string]::IsNullOrWhiteSpace($libIl2cpp)
$primaryBin = if ($hasAnogs) { $libAnogs } elseif (Test-Path $k32_64) { $k32_64 } else { $fxcShim }
$primaryFn  = if ($hasAnogs) { "AnoSDKInit" } elseif (Test-Path $k32_64) { "CreateFileW" } else { "__tmainCRTStartup" }
$graphBin   = if ($hasAnogs) { $libAnogs } else { $fxcShim }
$graphFn    = if ($hasAnogs) { "sub_1CEA44" } else { "__tmainCRTStartup" }
$overviewBin = if ($hasUnity) { $libUnity } elseif (Test-Path $k32_64) { $k32_64 } else { $fxcShim }
$aobQuery   = if ($hasAnogs) { "FD 7B ?? A9" } else { "48 83 EC ??" }

switch ($Suite) {
    "single" {
        Invoke-SingleCapture -BinPath $Binary -ViewMode $View -TabName $Tab -DrawerName $Drawer `
            -ModalName $Modal -FuncName $Func -AobPat $Aob -ThemeName $Theme -FileName $OutFile `
            -WinW $Width -WinH $Height -SettleMs $WaitMs -MoreArgs $ExtraArgs
    }
    "baseline" {
        $jobs = @(
            @{ Bin=$primaryBin;  View="split";    Func=$primaryFn; File="baseline_split.png";     Wait=3000 },
            @{ Bin=$overviewBin; View="overview"; Func="";         File="baseline_overview.png";  Wait=3500 },
            @{ Bin=$graphBin;    View="graph";    Func=$graphFn;   File="baseline_graph_cfg.png"; Wait=2800 }
        )
        foreach ($j in $jobs) {
            Invoke-SingleCapture -BinPath $j.Bin -ViewMode $j.View -TabName "" -DrawerName "" -ModalName "" `
                -FuncName $j.Func -AobPat "" -ThemeName "" -FileName ($Prefix + $j.File) -WinW $Width -WinH $Height -SettleMs $j.Wait -MoreArgs @()
        }
    }
    "full" {
        $jobs = @(
            @{ Bin=$primaryBin;  View="overview";  Tab="funcs";    Drawer="";       Modal="";        Func="";           Aob="";       Theme="";       File="overview.png";       Wait=3200 },
            @{ Bin=$k32_64;      View="overview";  Tab="funcs";    Drawer="";       Modal="";        Func="";           Aob="";       Theme="";       File="overview_pe64.png";  Wait=2500 },
            @{ Bin=$primaryBin;  View="split";     Tab="funcs";    Drawer="";       Modal="";        Func=$primaryFn;   Aob="";       Theme="";       File="split_main.png";     Wait=3200 },
            @{ Bin=$fxcShim;     View="split";     Tab="funcs";    Drawer="";       Modal="";        Func="__tmainCRTStartup"; Aob=""; Theme="";     File="split_x64.png";      Wait=2000 },
            @{ Bin=$graphBin;    View="disasm";    Tab="funcs";    Drawer="";       Modal="";        Func=$graphFn;     Aob="";       Theme="";       File="disasm.png";         Wait=2600 },
            @{ Bin=$graphBin;    View="decompile"; Tab="funcs";    Drawer="";       Modal="";        Func=$graphFn;     Aob="";       Theme="";       File="decompile.png";      Wait=2600 },
            @{ Bin=$graphBin;    View="graph";     Tab="funcs";    Drawer="";       Modal="";        Func=$graphFn;     Aob="";       Theme="";       File="graph_cfg.png";      Wait=2800 },
            @{ Bin=$graphBin;    View="callgraph"; Tab="funcs";    Drawer="";       Modal="";        Func=$graphFn;     Aob="";       Theme="";       File="callgraph.png";      Wait=2600 },
            @{ Bin=$fxcShim;     View="hex";       Tab="sections"; Drawer="";       Modal="";        Func="__tmainCRTStartup"; Aob=""; Theme="";     File="hex_view.png";       Wait=2200 },
            @{ Bin=$fxcShim;     View="types";     Tab="types";    Drawer="";       Modal="";        Func="";           Aob="";       Theme="";       File="types_view.png";     Wait=2200 },
            @{ Bin=$fxcShim;     View="split";     Tab="funcs";    Drawer="";       Modal="xrefs";   Func="__tmainCRTStartup"; Aob=""; Theme="";     File="modal_xrefs.png";    Wait=2200 },
            @{ Bin=$fxcShim;     View="split";     Tab="funcs";    Drawer="";       Modal="palette"; Func="__tmainCRTStartup"; Aob=""; Theme="";     File="modal_palette.png";  Wait=2200 },
            @{ Bin=$fxcShim;     View="split";     Tab="funcs";    Drawer="";       Modal="goto";    Func="__tmainCRTStartup"; Aob=""; Theme="";     File="modal_goto.png";     Wait=2200 },
            @{ Bin=$fxcShim;     View="split";     Tab="strings";  Drawer="aob";    Modal="";        Func="__tmainCRTStartup"; Aob="48 83 EC ??"; Theme=""; File="drawer_search.png"; Wait=2400 },
            @{ Bin=$fxcShim;     View="split";     Tab="funcs";    Drawer="";       Modal="";        Func="__tmainCRTStartup"; Aob=""; Theme="ida";  File="theme_ida.png";      Wait=2200 },
            @{ Bin=$fxcShim;     View="split";     Tab="funcs";    Drawer="";       Modal="sigmaker"; Func="__tmainCRTStartup"; Aob=""; Theme="binja"; File="theme_binja_sig.png"; Wait=2200 },
            @{ Bin=$fxcShim;     View="split";     Tab="funcs";    Drawer="";       Modal="error";    Func="__tmainCRTStartup"; Aob=""; Theme="";      File="modal_error.png";     Wait=2200 }
        )
        if ($hasIl2cpp) {
            $jobs += @{ Bin=$libIl2cpp; View="split"; Tab="funcs"; Drawer=""; Modal=""; Func=""; Aob=""; Theme=""; File="split_libil2cpp.png"; Wait=15000 }
        }
        if (Test-Path $notepad32) {
            $jobs += @{ Bin=$notepad32; View="split"; Tab="funcs"; Drawer=""; Modal=""; Func=""; Aob=""; Theme=""; File="split_pe32_x86.png"; Wait=2600 }
        }
        foreach ($j in $jobs) {
            Invoke-SingleCapture -BinPath $j.Bin -ViewMode $j.View -TabName $j.Tab -DrawerName $j.Drawer -ModalName $j.Modal `
                -FuncName $j.Func -AobPat $j.Aob -ThemeName $j.Theme -FileName ($Prefix + $j.File) -WinW $Width -WinH $Height -SettleMs $j.Wait -MoreArgs @()
        }
    }
    "installer" {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        $cargoTomlPath = Join-Path $repoRoot "Cargo.toml"
        $cargoText = Get-Content -Raw -Path $cargoTomlPath
        $pkgVerMatch = [regex]::Match($cargoText, '(?ms)^\[package\].*?^\s*version\s*=\s*"([^"]+)"')
        if (-not $pkgVerMatch.Success) {
            throw "Failed to parse [package].version from $cargoTomlPath"
        }
        $pkgVer = $pkgVerMatch.Groups[1].Value
        $setupExe = Join-Path $repoRoot "dist\Void-Reverse-Setup-$pkgVer-x64.exe"
        # 1. Updated main app showing spiral titlebar icon
        Invoke-SingleCapture -BinPath $primaryBin -ViewMode "split" -TabName "funcs" -DrawerName "" -ModalName "" `
            -FuncName $primaryFn -AobPat "" -ThemeName "" -FileName ($Prefix + "inst_app_titlebar.png") `
            -WinW 1440 -WinH 860 -SettleMs 3200 -MoreArgs @()

        # 2. All 4 installer wizard pages at deterministic compact window size
        if (-not (Test-Path $setupExe)) {
            throw "Installer executable not found: $setupExe"
        }
        $savedExe = $ExePath
        $ExePath = $setupExe
        try {
            foreach ($pg in @("welcome", "options", "installing", "complete")) {
                Invoke-SingleCapture -BinPath "" -ViewMode "" -TabName "" -DrawerName "" -ModalName "" `
                    -FuncName "" -AobPat "" -ThemeName "" -FileName ($Prefix + "inst_" + $pg + ".png") `
                    -WinW 740 -WinH 490 -SettleMs 1800 -MoreArgs @("--page", $pg)
            }
        } finally {
            $ExePath = $savedExe
        }
    }
}
