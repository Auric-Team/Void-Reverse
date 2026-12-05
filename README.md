# Void-Reverse

Multi-threaded reverse-engineering workstation built in Rust with GPU-accelerated [GPUI](https://www.gpui.dev/) UI.

## Features

- **Universal Binary Loader (`src/core/loader.rs`)**: ELF32/64, PE32/64, and Mach-O32/64 parsing via `object` + `memmap2`, including sections, segments, exports, imports, `.plt`/`.got` stub resolution, `.init_array`/`.fini_array`, security mitigations (`PIE`, `NX`, `RELRO`, stack canary, `ASLR`, `CFG`), and per-section / windowed Shannon entropy.
- **Multi-Arch Disassembler (`src/core/disasm.rs`)**:
  - **x86 / x86-64**: `iced-x86` (Intel syntax, RIP-relative memory & branch target extraction)
  - **AArch64 / ARM32**: `yaxpeax-arm` (PC-relative branch, `ADRP`/`ADR`, and memory operand extraction)
- **Rayon-Parallel Analysis Engine (`src/core/analyzer.rs`)**:
  - Function boundary discovery (`.eh_frame` FDEs via `gimli`, PE `.pdata`, exports, symbols, `.plt`, MSVC/GCC prologue + `CALL` target scans, and `.text` gap blocks)
  - Basic-block CFG builder with `TrueBranch`/`FalseBranch`/`Fallthrough`/`Unconditional` edges and cyclomatic complexity
  - Parallel Code, Data, and `ADRP+ADD` / `ADRP+LDR` / RIP-relative String XREF indexing
  - Parallel ASCII & UTF-16LE string extraction and IDA-style wildcard AOB byte scanning (`FD 7B ?? A9`)
- **Hex-Rays-Style Decompiler (`src/decompiler/`)**: IR lifting, parameter & stack local recovery, `mov`/`movk` constant folding, callee-saved prologue/epilogue suppression, dominator/loop structuring (`if`/`else`/`while`), syntax-highlighted Pseudo-C viewer, and parallel full-binary `.c` export.
- **Workstation UI (`src/ui/`)**: Custom frameless dark titlebar, Overview + entropy bars, synchronized Split Disasm + Pseudo-C, interactive CFG Graph (zoom, pan, `Fit`, `100%`), Hex + ASCII view with live byte decoder and patching, XREF Inspector, Bottom Drawer (`AOB`, `Bookmarks`, `Patches`, `Log`), and `.voidproj` JSON save/load + patched binary export.

## Build & Test

```powershell
cargo build --release
cargo test --release
```

On Windows, `.cargo/config.toml` points `GPUI_FXC_PATH` to `tools/fxc_shim.exe`.

## CLI Usage

```powershell
void-reverse.exe [binary-path] [--view overview|split|disasm|decompile|graph|hex] [--tab funcs|exports|imports|strings|sections] [--drawer aob|bookmarks|patches|log] [--aob "<pattern>"] [--modal palette|goto|aob] [--func <name-or-va>]
```

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+O` | Open binary file |
| `Ctrl+S` | Save `.voidproj` annotations |
| `Ctrl+E` | Export all functions to `.c` |
| `Ctrl+K` | Command Palette |
| `Ctrl+Shift+F` | AOB Wildcard Scan |
| `G` | Go To address / symbol |
| `N` | Rename current function |
| `;` | Add / edit inline comment |
| `B` | Toggle bookmark at current VA |
| `P` | Patch bytes at current VA |
| `X` | Toggle right inspector |
| `Space` | Cycle Disasm / Graph / Split |
| `Esc` | Close modal / Navigate back |
