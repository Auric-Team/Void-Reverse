# Void-Reverse

Native GPU-accelerated binary analysis workstation and decompiler in Rust + [GPUI](https://www.gpui.dev/).

[![Release](https://img.shields.io/github/v/release/Auric-Team/Void-Reverse?include_prereleases&label=release&style=flat-square&color=38BDF8)](https://github.com/Auric-Team/Void-Reverse/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64-151A25?style=flat-square)](https://github.com/Auric-Team/Void-Reverse/releases)
[![Language](https://img.shields.io/badge/rust-2024-151A25?style=flat-square)](https://www.rust-lang.org/)

![Void-Reverse Split View](docs/screenshots/split-aarch64.png)

## Screenshots

| Control Flow Graph | Overview & Entropy |
| :---: | :---: |
| ![CFG Graph](docs/screenshots/cfg-graph.png) | ![Overview & Entropy](docs/screenshots/overview-entropy.png) |

| Hex & Live Patching | Multi-Arch (PE32 x86) |
| :---: | :---: |
| ![Hex Patching](docs/screenshots/hex-patch.png) | ![PE32 x86](docs/screenshots/pe32-x86.png) |

## Capabilities

| Area | Details |
|---|---|
| **Formats & Arches** | ELF32/64, PE32/64, Mach-O32/64; AArch64, ARM32/Thumb (`yaxpeax-arm`), x86 / x86-64 (`iced-x86`) |
| **Analysis** | `.eh_frame` FDEs (`gimli`), PE `.pdata`, Mach-O function starts, MSVC/GCC prologues + `CALL` seeding, CFG & cyclomatic complexity, Code/Data/`ADRP`/RIP-relative XREFs, ASCII/UTF-16LE strings, wildcard AOB scan, Shannon entropy, security mitigations (`PIE`, `NX`, `RELRO`, canary, `ASLR`, `CFG`) |
| **Decompiler** | SSA-free IR lifting, parameter & stack local recovery, `mov`/`movk` constant folding, callee-saved spill suppression, dominator/loop structuring (`if`/`else`/`while`), interactive Pseudo-C tokens, parallel full-binary `.c` export (`gcc -fsyntax-only` clean) |
| **Workspace** | Synchronized `Split` (`Disasm` + `Pseudo-C`), interactive `Graph` (zoom/pan/`Fit`/`100%`), `Hex` + byte decoder + patching, `XREF` inspector, `.voidproj` save/load, patched binary export |

## Benchmarks

Measured on Windows x64 (`release` build, multi-threaded `rayon` pipeline):

| Binary | Format / Arch | Size | Functions | XREFs | Time |
|---|---|---:|---:|---:|---:|
| `libanogs.so` | ELF64 AArch64 | 5.70 MB | 17,265 | 75,544 | 461 ms |
| `libil2cpp.so` | ELF64 AArch64 | 44.29 MB | 125,364 | 504,437 | 3.81 s |
| `libunity.so` | ELF64 AArch64 | 25.24 MB | 66,761 | 357,050 | 4.84 s |
| `ntdll.dll` | PE64 x86-64 | 2.58 MB | 6,331 | 45,620 | 204 ms |
| `kernel32.dll` | PE64 x86-64 | 862 KB | 2,555 | 16,762 | 76 ms |
| `SysWOW64\notepad.exe` | PE32 x86 | 308 KB | 553 | 4,298 | 61 ms |

## Download

Prebuilt Windows x64 binaries are available on the [Releases](https://github.com/Auric-Team/Void-Reverse/releases/latest) page.

## Build from Source

Requires Rust (2024 edition) on Windows x64. `.cargo/config.toml` routes `GPUI_FXC_PATH` to `tools/fxc_shim.exe`.

```powershell
cargo build --release
cargo test --release
```

## CLI

```powershell
void-reverse.exe [binary-path] [--view overview|split|disasm|decompile|graph|hex] [--tab funcs|exports|imports|strings|sections] [--drawer aob|bookmarks|patches|log] [--aob "<pattern>"] [--modal palette|goto|aob] [--func <name-or-va>]
```

## Keybindings

| Key | Action | Key | Action |
|---|---|---|---|
| `Ctrl+O` | Open binary | `G` | Go to VA / symbol |
| `Ctrl+S` | Save `.voidproj` | `N` | Rename function |
| `Ctrl+E` | Export full `.c` | `;` | Edit inline comment |
| `Ctrl+K` | Command palette | `B` | Toggle bookmark |
| `Ctrl+Shift+F` | Wildcard AOB scan | `P` | Patch bytes at VA |
| `Space` | Cycle Disasm / Graph / Split | `X` | Toggle inspector |
| `Alt+Left` / `Esc` | Navigate back / close modal | `Alt+Right` | Navigate forward |

## MCP Integration

Native Model Context Protocol support (107 tools, 13 resources, 8 prompts, plus live two-way GUI sync via loopback `mcp_bridge.json`) ships in [Void-Reverse-MCP](https://github.com/Auric-Team/Void-Reverse-MCP). Launch `void-reverse.exe` normally to enable the loopback IPC bridge, or opt out with `--no-mcp-bridge` / `VOID_REVERSE_DISABLE_MCP_BRIDGE=1`.
