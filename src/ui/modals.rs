use std::cell::{Cell, RefCell};
use std::ops::Range;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use gpui::{
    AnyElement, App, BoxShadow, ClipboardItem, Context, FontWeight, InteractiveElement,
    IntoElement, MouseButton, MouseDownEvent, ParentElement, PathBuilder, ScrollStrategy,
    StatefulInteractiveElement, Styled, UniformListScrollHandle, Window, canvas, div, hsla, point,
    px, uniform_list,
};

use crate::ui::state::{ActiveModal, BottomTab, SearchMode, SidebarTab, ViewMode};
use crate::ui::theme::{self, ThemeId, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{Architecture, XrefKind};

pub(crate) const PRIMARY_CTA_BG: u32 = 0x3A76F0;
pub(crate) const PRIMARY_CTA_HOVER: u32 = 0x4C86F7;
pub(crate) const PRIMARY_CTA_BORDER: u32 = 0x76A7FF;

const MODAL_RADIUS: f32 = 6.0;
const CONTROL_RADIUS: f32 = 4.0;
const PALETTE_ROW_H: f32 = 30.0;
const XREF_ROW_H: f32 = 26.0;
const XREF_MAX_ROWS: usize = 500;

thread_local! {
    static LAST_MODAL_KEY: Cell<u64> = const { Cell::new(0) };
    static PALETTE_SCROLL: RefCell<ModalListScroll> = RefCell::new(ModalListScroll::default());
    static XREF_SCROLL: RefCell<ModalListScroll> = RefCell::new(ModalListScroll::default());
}

struct ModalListScroll {
    handle: UniformListScrollHandle,
    last_sel: usize,
    view_top: usize,
    last_query: String,
    last_context: u64,
}

impl Default for ModalListScroll {
    fn default() -> Self {
        Self {
            handle: UniformListScrollHandle::new(),
            last_sel: 0,
            view_top: 0,
            last_query: String::new(),
            last_context: 0,
        }
    }
}

impl ModalListScroll {
    fn sync(
        &mut self,
        context_key: u64,
        query: &str,
        sel_idx: usize,
        total: usize,
        visible_rows: usize,
    ) -> UniformListScrollHandle {
        if self.last_context != context_key || self.last_query != query {
            self.last_context = context_key;
            self.last_query.clear();
            self.last_query.push_str(query);
            self.last_sel = sel_idx;
            self.view_top = 0;
            if total > 0 {
                self.handle.scroll_to_item(0, ScrollStrategy::Top);
            }
            return self.handle.clone();
        }

        if total == 0 || visible_rows == 0 {
            self.last_sel = 0;
            self.view_top = 0;
            return self.handle.clone();
        }

        let max_top = total.saturating_sub(visible_rows);
        if self.view_top > max_top {
            self.view_top = max_top;
        }

        if sel_idx != self.last_sel {
            if sel_idx < self.view_top {
                self.view_top = sel_idx;
                self.handle.scroll_to_item(sel_idx, ScrollStrategy::Top);
            } else if sel_idx >= self.view_top + visible_rows {
                self.view_top = sel_idx + 1 - visible_rows;
                self.handle.scroll_to_item(sel_idx, ScrollStrategy::Bottom);
            }
            self.last_sel = sel_idx;
        }

        self.handle.clone()
    }
}

pub struct PaletteCmd {
    pub label: &'static str,
    pub category: &'static str,
    pub shortcut: &'static str,
    pub exec: fn(&mut VoidWorkspace, &mut Window, &mut Context<VoidWorkspace>),
}

fn require_binary_loaded(
    w: &mut VoidWorkspace,
    win: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> bool {
    if w.state.analysis.is_some() {
        true
    } else {
        w.close_modal(win, cx);
        w.set_status("Open a binary first", true, cx);
        false
    }
}

pub fn palette_commands() -> &'static [PaletteCmd] {
    static CMDS: &[PaletteCmd] = &[
        PaletteCmd {
            label: "Open Binary File...",
            category: "File",
            shortcut: "Ctrl+O",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.open_binary_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Save Project (.vrev / .voidproj)",
            category: "File",
            shortcut: "Ctrl+S",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.save_project_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Save Project As...",
            category: "File",
            shortcut: "Ctrl+Shift+S",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.save_project_as_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Load Project...",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.load_project_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Export Full Pseudo-C (.c)",
            category: "File",
            shortcut: "Ctrl+Shift+E",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.export_all_c(cx);
            },
        },
        PaletteCmd {
            label: "Export C Header (.h)",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.export_header_h_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Export Disassembly (.asm)",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.export_disasm_asm(cx);
            },
        },
        PaletteCmd {
            label: "Export Symbols (.json)",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.export_symbols_json(cx);
            },
        },
        PaletteCmd {
            label: "Export IDA Script (.idc)",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.export_ida_idc_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Export Ghidra Script (.py)",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.export_ghidra_py_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Export Patched Binary",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.close_modal(win, cx);
                w.export_patched_binary(cx);
            },
        },
        PaletteCmd {
            label: "Go To Address / Symbol",
            category: "Jump",
            shortcut: "G",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.open_modal(ActiveModal::GoTo, win, cx);
            },
        },
        PaletteCmd {
            label: "Jump to Entry Point",
            category: "Jump",
            shortcut: "",
            exec: |w, win, cx| {
                let Some(entry) = w.state.analysis.as_ref().map(|a| a.image.entry_point) else {
                    w.close_modal(win, cx);
                    w.set_status("Open a binary first", true, cx);
                    return;
                };
                w.close_modal(win, cx);
                w.jump_to_va(entry, true, cx);
            },
        },
        PaletteCmd {
            label: "Navigate Back",
            category: "Jump",
            shortcut: "Alt+Left",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.nav_back(cx);
            },
        },
        PaletteCmd {
            label: "Navigate Forward",
            category: "Jump",
            shortcut: "Alt+Right",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.nav_forward(cx);
            },
        },
        PaletteCmd {
            label: "Cross References (XREFs) Popup",
            category: "Jump",
            shortcut: "X",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                let va = w.state.current_va;
                w.open_modal(ActiveModal::Xrefs(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Undo Last Edit",
            category: "Edit",
            shortcut: "Ctrl+Z",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.undo(cx);
            },
        },
        PaletteCmd {
            label: "Redo Last Edit",
            category: "Edit",
            shortcut: "Ctrl+Y",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.redo(cx);
            },
        },
        PaletteCmd {
            label: "Toggle Bookmark at Cursor",
            category: "Edit",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                let va = w.state.current_va;
                w.close_modal(win, cx);
                w.toggle_bookmark(va, cx);
            },
        },
        PaletteCmd {
            label: "Rename Function / Symbol",
            category: "Edit",
            shortcut: "N",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                w.open_modal(ActiveModal::Rename(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Set Function Prototype / Retype",
            category: "Types",
            shortcut: "Y",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                w.open_modal(ActiveModal::Retype(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Add C Struct / Local Type",
            category: "Types",
            shortcut: "",
            exec: |w, win, cx| w.open_modal(ActiveModal::AddStruct, win, cx),
        },
        PaletteCmd {
            label: "Inline Comment at Cursor",
            category: "Edit",
            shortcut: ";",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                let va = w.state.current_va;
                w.open_modal(ActiveModal::Comment(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Patch Bytes at Cursor",
            category: "Edit",
            shortcut: "Ctrl+E",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                let va = w.state.current_va;
                w.open_modal(ActiveModal::PatchBytes(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Generate Unique Signature (SigMaker)",
            category: "Analysis",
            shortcut: "",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                let va = w.state.current_va;
                w.open_sigmaker(va, win, cx);
            },
        },
        PaletteCmd {
            label: "Search AOB / Byte Pattern",
            category: "Search",
            shortcut: "Alt+B",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.open_modal(ActiveModal::AobScan, win, cx);
            },
        },
        PaletteCmd {
            label: "Search Text / Strings",
            category: "Search",
            shortcut: "Alt+T",
            exec: |w, win, cx| {
                if !require_binary_loaded(w, win, cx) {
                    return;
                }
                w.open_modal(ActiveModal::TextSearch, win, cx);
            },
        },
        PaletteCmd {
            label: "View: Overview Dashboard",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Overview;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Split (Disasm + Decompile)",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Split;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Disassembly",
            category: "View",
            shortcut: "Tab",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Disasm;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Decompiler (Pseudo-C)",
            category: "View",
            shortcut: "Tab",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Decompile;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Control Flow Graph (CFG)",
            category: "View",
            shortcut: "Space",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Graph;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Call Graph",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::CallGraph;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Hex Editor",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Hex;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Local Types / Structs",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Types;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Toggle Utility Drawer",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.show_bottom = !w.state.show_bottom;
                w.state.bottom_tab = BottomTab::AobSearch;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Open Command Console",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.show_bottom = true;
                w.state.bottom_tab = BottomTab::Console;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Open Names Table",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.show_sidebar = true;
                w.state.sidebar_tab = SidebarTab::Names;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Theme: Carbon Graphite",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.set_theme(ThemeId::Carbon, cx);
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Theme: IDA Classic Dark",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.set_theme(ThemeId::IdaDark, cx);
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Theme: Binary Ninja Charcoal",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.set_theme(ThemeId::BinjaCharcoal, cx);
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Check for Updates...",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.open_update_modal_and_check(win, cx);
            },
        },
    ];
    CMDS
}

pub fn filtered_palette_indices(query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    palette_commands()
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            q.is_empty()
                || c.label.to_ascii_lowercase().contains(&q)
                || c.category.to_ascii_lowercase().contains(&q)
                || c.shortcut.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect()
}

#[derive(Clone)]
pub struct ModalXrefRow {
    pub dir: &'static str,
    pub kind_label: &'static str,
    pub kind_col: u32,
    pub target_va: u64,
    pub context: String,
    pub detail: String,
}

pub fn collect_modal_xrefs(ws: &VoidWorkspace, va: u64, filter: &str) -> Vec<ModalXrefRow> {
    let t = theme::p();
    let Some(analysis) = &ws.state.analysis else {
        return Vec::new();
    };
    let s = &ws.state;
    let q = filter.trim().to_ascii_lowercase();
    let mut rows = Vec::new();

    let func_va = analysis.function_at(va).map(|f| f.va);
    let mut to_entries = analysis.xrefs_to.get(&va).cloned().unwrap_or_default();
    if let Some(fva) = func_va
        && fva != va
        && let Some(fe) = analysis.xrefs_to.get(&fva)
    {
        for x in fe {
            if !to_entries
                .iter()
                .any(|e| e.from_va == x.from_va && e.to_va == x.to_va)
            {
                to_entries.push(x.clone());
            }
        }
    }

    for x in to_entries {
        let (kl, kc) = xref_kind_style(x.kind, t);
        let ctx = x
            .from_func_va
            .and_then(|fv| s.resolve_name_at_va(fv))
            .unwrap_or_else(|| format_modal_va(x.from_va));
        rows.push(ModalXrefRow {
            dir: "TO",
            kind_label: kl,
            kind_col: kc,
            target_va: x.from_va,
            context: ctx,
            detail: x.insn_text,
        });
    }

    let mut from_entries = analysis.xrefs_from.get(&va).cloned().unwrap_or_default();
    if from_entries.is_empty()
        && let Some(fva) = func_va
        && let Some(f) = analysis.function_at(fva)
    {
        for &callee in f.callees.iter().take(64) {
            from_entries.push(void_reverse::core::types::XrefEntry {
                from_va: fva,
                from_func_va: Some(fva),
                to_va: callee,
                kind: XrefKind::Call,
                insn_text: s
                    .resolve_name_at_va(callee)
                    .unwrap_or_else(|| format!("sub_{callee:x}")),
            });
        }
        for &sva in f.string_refs.iter().take(64) {
            let preview = s
                .string_at_va(sva)
                .map(|st| format!("\"{}\"", st.value.chars().take(48).collect::<String>()))
                .unwrap_or_else(|| format_modal_va(sva));
            from_entries.push(void_reverse::core::types::XrefEntry {
                from_va: fva,
                from_func_va: Some(fva),
                to_va: sva,
                kind: XrefKind::StringRef,
                insn_text: preview,
            });
        }
    }

    for x in from_entries {
        let (kl, kc) = xref_kind_style(x.kind, t);
        let ctx = s
            .resolve_name_at_va(x.to_va)
            .unwrap_or_else(|| format_modal_va(x.to_va));
        rows.push(ModalXrefRow {
            dir: "FROM",
            kind_label: kl,
            kind_col: kc,
            target_va: x.to_va,
            context: ctx,
            detail: x.insn_text,
        });
    }

    if q.is_empty() {
        rows
    } else {
        rows.into_iter()
            .filter(|r| {
                r.context.to_ascii_lowercase().contains(&q)
                    || r.detail.to_ascii_lowercase().contains(&q)
                    || r.kind_label.to_ascii_lowercase().contains(&q)
                    || r.dir.to_ascii_lowercase().contains(&q)
                    || format!("{:x}", r.target_va).contains(&q)
            })
            .collect()
    }
}

fn xref_kind_style(kind: XrefKind, t: &theme::ThemePalette) -> (&'static str, u32) {
    match kind {
        XrefKind::Call => ("CALL", t.syn_symbol),
        XrefKind::Jump => ("JMP", t.syn_ctrl),
        XrefKind::CondJump => ("JCC", t.syn_ctrl),
        XrefKind::DataRead => ("READ", t.syn_load_store),
        XrefKind::DataWrite => ("WRIT", t.status_warn),
        XrefKind::AddressLoad => ("LEA", t.syn_load_store),
        XrefKind::StringRef => ("STR", t.syn_string),
    }
}

fn modal_key(modal: &ActiveModal) -> u64 {
    match modal {
        ActiveModal::None => 0,
        ActiveModal::GoTo => 1,
        ActiveModal::Xrefs(va) => 2u64.wrapping_shl(56) ^ *va,
        ActiveModal::Rename(va) => 3u64.wrapping_shl(56) ^ *va,
        ActiveModal::Comment(va) => 4u64.wrapping_shl(56) ^ *va,
        ActiveModal::Retype(va) => 5u64.wrapping_shl(56) ^ *va,
        ActiveModal::AddStruct => 6,
        ActiveModal::AobScan => 7,
        ActiveModal::TextSearch => 8,
        ActiveModal::PatchBytes(va) => 9u64.wrapping_shl(56) ^ *va,
        ActiveModal::SigMaker(va) => 10u64.wrapping_shl(56) ^ *va,
        ActiveModal::Update => 11,
        ActiveModal::ErrorReport { .. } => 12,
        ActiveModal::CommandPalette => 13,
    }
}

fn modal_expects_text_input(modal: &ActiveModal) -> bool {
    matches!(
        modal,
        ActiveModal::GoTo
            | ActiveModal::Xrefs(_)
            | ActiveModal::Rename(_)
            | ActiveModal::Comment(_)
            | ActiveModal::Retype(_)
            | ActiveModal::AddStruct
            | ActiveModal::AobScan
            | ActiveModal::TextSearch
            | ActiveModal::PatchBytes(_)
            | ActiveModal::CommandPalette
    )
}

fn loaded_arch(ws: &VoidWorkspace) -> Option<&Architecture> {
    ws.state.analysis.as_ref().map(|a| &a.image.arch)
}

fn aob_example_for_arch(arch: Option<&Architecture>) -> (&'static str, &'static str) {
    match arch {
        Some(Architecture::X86_64) => (
            "48 83 EC ?? 48 89 5C 24 ??",
            "Hex bytes with ?? wildcards — e.g. 48 83 EC ??",
        ),
        Some(Architecture::X86) => (
            "55 8B EC 83 EC ??",
            "Hex bytes with ?? wildcards — e.g. 55 8B EC ??",
        ),
        Some(Architecture::AArch64) => (
            "FD 7B ?? A9 ?? ?? ?? 91",
            "Hex bytes with ?? wildcards — e.g. FD 7B ?? A9",
        ),
        Some(Architecture::Arm32) => (
            "2D E9 ?? 48 ?? B0",
            "Hex bytes with ?? wildcards — e.g. 2D E9 ?? 48",
        ),
        _ => (
            "48 83 EC ??  or  FD 7B ?? A9",
            "Hex bytes with ?? wildcards — e.g. 48 83 EC ?? (x64) or FD 7B ?? A9 (ARM64)",
        ),
    }
}

fn patch_example_for_arch(arch: Option<&Architecture>) -> (&'static str, &'static str) {
    match arch {
        Some(Architecture::X86_64 | Architecture::X86) => (
            "90 90 90",
            "Space-separated hex bytes (e.g. 90 90 90 or C3) — updates disassembly live",
        ),
        Some(Architecture::AArch64) => (
            "1F 20 03 D5",
            "Space-separated hex bytes (e.g. 1F 20 03 D5 for NOP) — updates disassembly live",
        ),
        Some(Architecture::Arm32) => (
            "00 F0 20 E3",
            "Space-separated hex bytes (e.g. 00 F0 20 E3 for NOP) — updates disassembly live",
        ),
        _ => (
            "90 90 90",
            "Space-separated hex bytes (e.g. 90 90 90 or 1F 20 03 D5) — updates disassembly live",
        ),
    }
}

fn goto_example(ws: &VoidWorkspace) -> (String, String) {
    if let Some(analysis) = &ws.state.analysis {
        let sample_va = if analysis.image.entry_point != 0 {
            analysis.image.entry_point
        } else {
            analysis
                .functions
                .first()
                .map(|f| f.va)
                .unwrap_or(if analysis.image.arch.is_64bit() {
                    0x14000_1000
                } else {
                    0x0040_1000
                })
        };
        let va_str = format_modal_va(sample_va);
        (
            format!("{va_str}, off:0x200, or symbol name..."),
            format!("Hex virtual address ({va_str}), file offset (off:0x200), or function / export name"),
        )
    } else {
        (
            "0x140001000, off:0x200, or symbol name...".to_string(),
            "Hex virtual address (0x140001000), file offset (off:0x200), or function / export name"
                .to_string(),
        )
    }
}

fn desired_placeholder(ws: &VoidWorkspace, modal: &ActiveModal) -> String {
    let arch = loaded_arch(ws);
    match modal {
        ActiveModal::CommandPalette => {
            "Filter commands (e.g. export, graph, theme, update)...".to_string()
        }
        ActiveModal::GoTo => goto_example(ws).0,
        ActiveModal::Xrefs(_) => "Filter references by VA, function, or kind...".to_string(),
        ActiveModal::Rename(_) => "Enter new identifier...".to_string(),
        ActiveModal::Comment(_) => "Enter inline comment...".to_string(),
        ActiveModal::Retype(_) => "int64_t func_name(void* ctx, uint32_t flags)".to_string(),
        ActiveModal::AddStruct => "struct MyCtx { uint32_t magic; void* data; };".to_string(),
        ActiveModal::AobScan => aob_example_for_arch(arch).0.to_string(),
        ActiveModal::TextSearch => "Enter ASCII / UTF-8 / UTF-16 text or symbol...".to_string(),
        ActiveModal::PatchBytes(_) => patch_example_for_arch(arch).0.to_string(),
        _ => String::new(),
    }
}

enum InputValidation {
    None,
    Info(String),
    Error(String),
}

fn validate_modal_input(ws: &VoidWorkspace, modal: &ActiveModal) -> InputValidation {
    let raw = ws.state.modal_input.value.trim();
    match modal {
        ActiveModal::AobScan => {
            if raw.is_empty() {
                return InputValidation::None;
            }
            match void_reverse::core::analyzer::parse_aob_pattern(raw) {
                Ok(parsed) => InputValidation::Info(format!(
                    "{} {} in pattern",
                    parsed.len(),
                    pluralize(parsed.len(), "byte", "bytes")
                )),
                Err(err) => InputValidation::Error(err.to_string()),
            }
        }
        ActiveModal::PatchBytes(_) => {
            if raw.is_empty() {
                return InputValidation::None;
            }
            let mut count = 0usize;
            for tok in raw.split_whitespace() {
                let cleaned = tok
                    .strip_prefix("0x")
                    .or_else(|| tok.strip_prefix("0X"))
                    .unwrap_or(tok);
                if cleaned.is_empty() || cleaned.len() > 2 || u8::from_str_radix(cleaned, 16).is_err()
                {
                    return InputValidation::Error(format!(
                        "Invalid hex byte \"{tok}\" — expected 00..FF"
                    ));
                }
                count += 1;
            }
            InputValidation::Info(format!(
                "{count} {} ready to write",
                pluralize(count, "byte", "bytes")
            ))
        }
        ActiveModal::Rename(_) => {
            if raw.is_empty() {
                return InputValidation::Info("Empty input restores default auto-generated name".into());
            }
            if raw.chars().any(char::is_whitespace) {
                return InputValidation::Error("Symbol identifier cannot contain whitespace".into());
            }
            InputValidation::None
        }
        ActiveModal::AddStruct => {
            if raw.is_empty() {
                return InputValidation::None;
            }
            let opens = raw.matches('{').count();
            let closes = raw.matches('}').count();
            if opens != closes {
                return InputValidation::Error(format!(
                    "Unbalanced braces ({opens} opening, {closes} closing)"
                ));
            }
            InputValidation::None
        }
        ActiveModal::GoTo => {
            if raw.is_empty() {
                return InputValidation::None;
            }
            if let Some(off_str) = raw.strip_prefix("off:").or_else(|| raw.strip_prefix("OFF:")) {
                let hex = off_str
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| off_str.trim().strip_prefix("0X"))
                    .unwrap_or(off_str.trim());
                if let Ok(off) = usize::from_str_radix(hex, 16) {
                    if let Some(analysis) = &ws.state.analysis {
                        return match analysis.image.offset_to_va(off) {
                            Some(va) => InputValidation::Info(format!(
                                "File offset 0x{off:X} maps to {}",
                                format_modal_va(va)
                            )),
                            None => InputValidation::Info(format!(
                                "File offset 0x{off:X} (unmapped raw offset)"
                            )),
                        };
                    }
                } else {
                    return InputValidation::Error("Invalid hex file offset after off:".into());
                }
            }
            InputValidation::None
        }
        _ => InputValidation::None,
    }
}

pub fn render_modal_overlay(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> Option<AnyElement> {
    let modal = ws.state.modal.clone();
    if matches!(modal, ActiveModal::None) {
        LAST_MODAL_KEY.with(|k| k.set(0));
        return None;
    }

    // Ensure CLI `--modal <name>` launches auto-focus their text field once and always
    // carry architecture-appropriate placeholders.
    let key = modal_key(&modal);
    let just_opened = LAST_MODAL_KEY.with(|k| {
        let prev = k.get();
        if prev != key {
            k.set(key);
            true
        } else {
            false
        }
    });
    if modal_expects_text_input(&modal) {
        let expected_ph = desired_placeholder(ws, &modal);
        if just_opened
            || ws.state.modal_input.placeholder.is_empty()
            || matches!(
                modal,
                ActiveModal::AobScan | ActiveModal::PatchBytes(_) | ActiveModal::GoTo
            )
        {
            ws.state.modal_input.placeholder = expected_ph;
        }
        if just_opened && !ws.state.modal_input.focus.is_focused(window) {
            ws.state.modal_input.focus.focus(window);
        }
    }

    let t = theme::p();
    let vp = window.viewport_size();
    let vw: f32 = vp.width.into();
    let vh: f32 = vp.height.into();
    let top_pad = (vh * 0.10).clamp(24.0, 82.0);
    let max_card_h = (vh - top_pad - 24.0).clamp(240.0, 760.0);
    let header_h = 42.0;
    let body_budget_h = (max_card_h - header_h).max(180.0);

    let arch = loaded_arch(ws);
    let (title, header_chip, hint, action_label, target_w): (
        String,
        Option<String>,
        String,
        &'static str,
        f32,
    ) = match &modal {
        ActiveModal::GoTo => (
            "Go To Address or Symbol".to_string(),
            None,
            goto_example(ws).1,
            "Jump",
            520.0,
        ),
        ActiveModal::Xrefs(va) => {
            let sym = ws
                .state
                .resolve_name_at_va(*va)
                .map(|s| end_truncate(&s, 36));
            let title_text = match sym {
                Some(name) => format!("Cross References — {name}"),
                None => "Cross References".to_string(),
            };
            (
                title_text,
                Some(format_modal_va(*va)),
                String::new(),
                "",
                700.0,
            )
        }
        ActiveModal::Rename(va) => (
            "Rename Symbol".to_string(),
            Some(format_modal_va(*va)),
            "Enter a new identifier. Leave blank to restore the default auto-generated name."
                .to_string(),
            "Rename",
            480.0,
        ),
        ActiveModal::Comment(va) => (
            "Inline Comment".to_string(),
            Some(format_modal_va(*va)),
            "Repeatable annotation shown beside disassembly and decompiler output. Leave blank to clear."
                .to_string(),
            "Save",
            500.0,
        ),
        ActiveModal::Retype(va) => (
            "Edit Function Prototype".to_string(),
            Some(format_modal_va(*va)),
            "C signature declaration — e.g. int64_t init_ctx(void* ctx, uint32_t flags)".to_string(),
            "Apply",
            560.0,
        ),
        ActiveModal::AddStruct => (
            "Define C Struct or Local Type".to_string(),
            None,
            "Single-line C struct, enum, or typedef — e.g. struct MyCtx { uint32_t magic; void* vtbl; };"
                .to_string(),
            "Add Type",
            600.0,
        ),
        ActiveModal::AobScan => {
            let arch_chip = arch.map(|a| a.display_name().to_string());
            (
                "AOB / Byte Pattern Scan".to_string(),
                arch_chip,
                aob_example_for_arch(arch).1.to_string(),
                "Scan",
                530.0,
            )
        }
        ActiveModal::TextSearch => (
            "Text & String Search".to_string(),
            None,
            "Case-insensitive substring search across decoded ASCII, UTF-8, UTF-16 strings and symbols."
                .to_string(),
            "Search",
            520.0,
        ),
        ActiveModal::PatchBytes(va) => (
            "Patch Bytes".to_string(),
            Some(format_modal_va(*va)),
            patch_example_for_arch(arch).1.to_string(),
            "Patch",
            520.0,
        ),
        ActiveModal::SigMaker(va) => (
            "Signature Generator".to_string(),
            Some(format_modal_va(*va)),
            "Unique IDA-style wildcard AOB pattern with relative branch and displacement offsets masked."
                .to_string(),
            "",
            580.0,
        ),
        ActiveModal::Update => (
            "Software Update".to_string(),
            Some(ws.state.update_backend.label().to_string()),
            String::new(),
            "",
            560.0,
        ),
        ActiveModal::ErrorReport { title, .. } => (
            end_truncate(&strip_inline_backticks(title), 58),
            None,
            String::new(),
            "",
            620.0,
        ),
        ActiveModal::CommandPalette => (
            "Command Palette".to_string(),
            None,
            String::new(),
            "",
            560.0,
        ),
        ActiveModal::None => return None,
    };

    let clamped_w = target_w.min((vw - 40.0).max(320.0));

    let content: AnyElement = match &modal {
        ActiveModal::CommandPalette => {
            render_command_palette(ws, key, body_budget_h, window, cx).into_any_element()
        }
        ActiveModal::Xrefs(va) => {
            render_xrefs_modal(ws, *va, key, body_budget_h, window, cx).into_any_element()
        }
        ActiveModal::SigMaker(_) => {
            render_sigmaker_modal(ws, &hint, body_budget_h, cx).into_any_element()
        }
        ActiveModal::Update => crate::ui::update_modal::render_update_modal_with_budget(
            ws,
            body_budget_h,
            cx,
        )
        .into_any_element(),
        ActiveModal::ErrorReport {
            title,
            cause,
            details,
            log_path,
        } => render_error_report_modal(
            title,
            cause,
            details,
            log_path.as_deref(),
            body_budget_h,
            cx,
        )
        .into_any_element(),
        _ => render_text_input_modal(ws, &modal, &hint, action_label, window, cx).into_any_element(),
    };

    Some(
        div()
            .id("modal-backdrop")
            .absolute()
            .inset_0()
            .bg(ca(0x000000, 0x99))
            .px(px(20.0))
            .pt(px(top_pad))
            .pb(px(24.0))
            .flex()
            .items_start()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.close_modal(window, cx);
                }),
            )
            .child(
                div()
                    .id("modal-card")
                    .w_full()
                    .max_w(px(clamped_w))
                    .max_h(px(max_card_h))
                    .overflow_hidden()
                    .bg(c(t.bg_panel))
                    .border_1()
                    .border_color(c(t.border))
                    .rounded(px(MODAL_RADIUS))
                    .shadow(modal_elevation_shadow())
                    .flex()
                    .flex_col()
                    .on_mouse_down(MouseButton::Left, |_ev, _w, cx| {
                        cx.stop_propagation();
                    })
                    // Pinned shared modal header
                    .child(
                        div()
                            .h(px(header_h))
                            .px(px(16.0))
                            .flex_shrink_0()
                            .border_b_1()
                            .border_color(c(t.border_subtle))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .font_family(theme::FONT_UI)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_size(px(13.0))
                                            .text_color(c(t.text_primary))
                                            .child(title),
                                    )
                                    .children(header_chip.map(|chip| {
                                        div()
                                            .flex_shrink_0()
                                            .px(px(6.0))
                                            .py(px(1.5))
                                            .rounded(px(CONTROL_RADIUS))
                                            .bg(c(t.bg_base))
                                            .border_1()
                                            .border_color(c(t.border_subtle))
                                            .font_family(theme::FONT_MONO)
                                            .text_size(px(10.0))
                                            .text_color(c(t.text_secondary))
                                            .whitespace_nowrap()
                                            .child(chip)
                                    })),
                            )
                            .child(
                                div()
                                    .id("modal-close-x")
                                    .w(px(24.0))
                                    .h(px(24.0))
                                    .flex_shrink_0()
                                    .rounded(px(CONTROL_RADIUS))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(|s| s.bg(c(t.bg_hover)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, window, cx| {
                                            this.close_modal(window, cx);
                                        }),
                                    )
                                    .child(render_close_x_glyph(t.text_secondary)),
                            ),
                    )
                    // Modal body + pinned footer
                    .child(content),
            )
            .into_any_element(),
    )
}

fn render_text_input_modal(
    ws: &VoidWorkspace,
    modal: &ActiveModal,
    hint: &str,
    action_label: &'static str,
    window: &Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let validation = validate_modal_input(ws, modal);
    let has_error = matches!(validation, InputValidation::Error(_));
    let requires_non_empty = matches!(
        modal,
        ActiveModal::GoTo
            | ActiveModal::AobScan
            | ActiveModal::TextSearch
            | ActiveModal::PatchBytes(_)
            | ActiveModal::AddStruct
    );
    let can_submit = !has_error && (!requires_non_empty || !ws.state.modal_input.value.trim().is_empty());

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(16.0))
                .py(px(14.0))
                .flex()
                .flex_col()
                .gap(px(9.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.5))
                        .text_color(c(t.text_secondary))
                        .child(hint.to_string()),
                )
                .child(ws.state.modal_input.render(
                    "modal-text-input",
                    window,
                    cx,
                    |this, window, cx| {
                        this.state.modal_input.focus.focus(window);
                        cx.notify();
                    },
                ))
                .children(match validation {
                    InputValidation::None => None,
                    InputValidation::Info(msg) => Some(
                        div()
                            .font_family(theme::FONT_UI)
                            .text_size(px(10.5))
                            .text_color(c(t.text_muted))
                            .child(msg),
                    ),
                    InputValidation::Error(msg) => Some(
                        div()
                            .font_family(theme::FONT_UI)
                            .text_size(px(10.5))
                            .text_color(c(t.status_err))
                            .child(msg),
                    ),
                }),
        )
        .child(
            modal_footer_bar()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(render_keycap("Enter"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("confirm"),
                        )
                        .child(div().w(px(6.0)))
                        .child(render_keycap("Esc"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("cancel"),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(modal_secondary_btn(
                            "modal-cancel",
                            "Cancel",
                            true,
                            cx.listener(|this, _ev, window, cx| {
                                this.close_modal(window, cx);
                            }),
                        ))
                        .child(modal_primary_btn(
                            "modal-submit",
                            action_label,
                            can_submit,
                            cx.listener(|this, _ev, window, cx| {
                                this.submit_modal(window, cx);
                            }),
                        )),
                ),
        )
}

fn render_command_palette(
    ws: &mut VoidWorkspace,
    context_key: u64,
    body_budget_h: f32,
    window: &Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let query = ws.state.modal_input.value.clone();
    let indices = Arc::new(filtered_palette_indices(&query));
    let total_all = palette_commands().len();
    let count = indices.len();
    let sel_idx = if count == 0 {
        0
    } else {
        ws.state.modal_selected_idx.min(count - 1)
    };
    ws.state.modal_selected_idx = sel_idx;

    // Reserve vertical space for top search input block (~54px) and footer bar (~34px)
    // and snap list viewport strictly to an integer multiple of PALETTE_ROW_H so the
    // bottom row is never sliced in half.
    let available_for_list = (body_budget_h - 92.0).max(PALETTE_ROW_H * 4.0);
    let max_visible = (available_for_list / PALETTE_ROW_H).floor().clamp(4.0, 11.0) as usize;
    let visible_rows = count.min(max_visible);
    let list_h = (visible_rows as f32) * PALETTE_ROW_H;

    let scroll_handle = PALETTE_SCROLL.with(|s| {
        s.borrow_mut()
            .sync(context_key, &query, sel_idx, count, max_visible)
    });

    let count_label = if query.trim().is_empty() {
        format!("{total_all} {}", pluralize(total_all, "command", "commands"))
    } else {
        format!("{count} of {total_all}")
    };

    let entity = cx.entity().clone();
    let list_indices = indices.clone();

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(14.0))
                .py(px(10.0))
                .flex_shrink_0()
                .border_b_1()
                .border_color(c(t.border_subtle))
                .child(ws.state.modal_input.render(
                    "palette-filter-input",
                    window,
                    cx,
                    |this, window, cx| {
                        this.state.modal_input.focus.focus(window);
                        cx.notify();
                    },
                )),
        )
        .child(if count == 0 {
            div()
                .h(px(120.0))
                .px(px(16.0))
                .bg(c(t.bg_base))
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(8.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(12.0))
                        .text_color(c(t.text_muted))
                        .child(format!(
                            "No commands match \"{}\"",
                            end_truncate(query.trim(), 32)
                        )),
                )
                .child(modal_secondary_btn(
                    "cmd-pal-clear",
                    "Clear Filter",
                    true,
                    cx.listener(|this, _ev, window, cx| {
                        this.state.modal_input.clear();
                        this.state.modal_selected_idx = 0;
                        this.state.modal_input.focus.focus(window);
                        cx.notify();
                    }),
                ))
                .into_any_element()
        } else {
            div()
                .w_full()
                .h(px(list_h))
                .bg(c(t.bg_base))
                .overflow_hidden()
                .child(
                    uniform_list(
                        "cmd-pal-list",
                        count,
                        move |range: Range<usize>, _w, _cx| {
                            let cmds = palette_commands();
                            let pal = theme::p();
                            let mut out = Vec::with_capacity(range.len());
                            for pos in range {
                                let Some(&cmd_i) = list_indices.get(pos) else {
                                    continue;
                                };
                                let cmd = &cmds[cmd_i];
                                let active = pos == sel_idx;
                                let exec = cmd.exec;
                                let ent = entity.clone();

                                let row = div()
                                    .id(("cmd-pal", cmd_i))
                                    .h(px(PALETTE_ROW_H))
                                    .w_full()
                                    .px(px(14.0))
                                    .bg(if active {
                                        c(pal.bg_selected)
                                    } else {
                                        c(pal.bg_base)
                                    })
                                    .border_l_2()
                                    .border_color(if active {
                                        c(PRIMARY_CTA_BG)
                                    } else {
                                        ca(pal.border, 0)
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(10.0))
                                    .cursor_pointer()
                                    .hover(|s| {
                                        s.bg(if active {
                                            c(pal.bg_selected)
                                        } else {
                                            c(pal.bg_hover)
                                        })
                                    })
                                    .on_mouse_down(MouseButton::Left, move |_ev, window, cx| {
                                        ent.update(cx, |this, cx| {
                                            exec(this, window, cx);
                                        });
                                    })
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .items_center()
                                            .gap(px(10.0))
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .w(px(58.0))
                                                    .flex_shrink_0()
                                                    .font_family(theme::FONT_UI)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_size(px(10.0))
                                                    .text_color(if active {
                                                        c(pal.text_secondary)
                                                    } else {
                                                        c(pal.text_muted)
                                                    })
                                                    .child(cmd.category),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .overflow_hidden()
                                                    .whitespace_nowrap()
                                                    .font_family(theme::FONT_UI)
                                                    .font_weight(if active {
                                                        FontWeight::MEDIUM
                                                    } else {
                                                        FontWeight::NORMAL
                                                    })
                                                    .text_size(px(12.0))
                                                    .text_color(c(pal.text_primary))
                                                    .child(end_truncate(cmd.label, 48)),
                                            ),
                                    )
                                    .children((!cmd.shortcut.is_empty()).then(|| {
                                        render_shortcut_keycaps(cmd.shortcut)
                                    }));
                                out.push(row);
                            }
                            out
                        },
                    )
                    .track_scroll(scroll_handle)
                    .h(px(list_h))
                    .w_full(),
                )
                .into_any_element()
        })
        .child(
            div()
                .h(px(32.0))
                .px(px(14.0))
                .flex_shrink_0()
                .bg(c(t.bg_surface))
                .border_t_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(render_keycap("Up/Down"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("navigate"),
                        )
                        .child(div().w(px(6.0)))
                        .child(render_keycap("Enter"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("run"),
                        )
                        .child(div().w(px(6.0)))
                        .child(render_keycap("Esc"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("close"),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(count_label),
                ),
        )
}

fn render_xrefs_modal(
    ws: &mut VoidWorkspace,
    va: u64,
    context_key: u64,
    body_budget_h: f32,
    window: &Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let query = ws.state.modal_input.value.clone();
    let mut all_rows = collect_modal_xrefs(ws, va, &query);
    let total_matched = all_rows.len();
    let truncated = total_matched > XREF_MAX_ROWS;
    if truncated {
        all_rows.truncate(XREF_MAX_ROWS);
    }
    let count = all_rows.len();
    let sel_idx = if count == 0 {
        0
    } else {
        ws.state.modal_selected_idx.min(count - 1)
    };
    ws.state.modal_selected_idx = sel_idx;

    let max_va_len = all_rows
        .iter()
        .map(|r| format_modal_va(r.target_va).len())
        .max()
        .unwrap_or(10);
    let va_col_w = ((max_va_len as f32) * 6.8 + 14.0).clamp(84.0, 138.0);
    let dir_col_w = 40.0;
    let kind_col_w = 44.0;
    let fn_col_w = 172.0;

    // Reserve space for search row (~50px), column header (~24px), and footer (~32px).
    let available_for_list = (body_budget_h - 110.0).max(XREF_ROW_H * 4.0);
    let max_visible = (available_for_list / XREF_ROW_H).floor().clamp(4.0, 12.0) as usize;
    let visible_rows = count.min(max_visible);
    let list_h = (visible_rows as f32) * XREF_ROW_H;

    let scroll_handle = XREF_SCROLL.with(|s| {
        s.borrow_mut()
            .sync(context_key, &query, sel_idx, count, max_visible)
    });

    let count_badge = if truncated {
        format!("{count} / {total_matched} refs")
    } else {
        format!("{total_matched} {}", pluralize(total_matched, "ref", "refs"))
    };

    let rows_arc = Arc::new(all_rows);
    let entity = cx.entity().clone();

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(14.0))
                .py(px(10.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(div().flex_1().min_w_0().child(ws.state.modal_input.render(
                    "xrefs-filter-input",
                    window,
                    cx,
                    |this, window, cx| {
                        this.state.modal_input.focus.focus(window);
                        cx.notify();
                    },
                )))
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(7.0))
                        .py(px(2.5))
                        .rounded(px(CONTROL_RADIUS))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_secondary))
                        .whitespace_nowrap()
                        .child(count_badge),
                ),
        )
        .child(
            div()
                .h(px(24.0))
                .px(px(14.0))
                .flex_shrink_0()
                .bg(c(t.bg_surface))
                .border_t_1()
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .gap(px(8.0))
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(10.0))
                .text_color(c(t.text_muted))
                .child(div().w(px(dir_col_w)).flex_shrink_0().child("Dir"))
                .child(div().w(px(kind_col_w)).flex_shrink_0().child("Kind"))
                .child(div().w(px(va_col_w)).flex_shrink_0().child("Address"))
                .child(div().w(px(fn_col_w)).flex_shrink_0().child("Function"))
                .child(div().flex_1().min_w_0().child("Instruction / Preview")),
        )
        .child(if count == 0 {
            div()
                .h(px(128.0))
                .px(px(16.0))
                .bg(c(t.bg_base))
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(8.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(12.0))
                        .text_color(c(t.text_muted))
                        .child(if query.trim().is_empty() {
                            "No cross-references found at this address".to_string()
                        } else {
                            format!(
                                "No references match \"{}\"",
                                end_truncate(query.trim(), 32)
                            )
                        }),
                )
                .children((!query.trim().is_empty()).then(|| {
                    modal_secondary_btn(
                        "xref-clear-filter",
                        "Clear Filter",
                        true,
                        cx.listener(|this, _ev, window, cx| {
                            this.state.modal_input.clear();
                            this.state.modal_selected_idx = 0;
                            this.state.modal_input.focus.focus(window);
                            cx.notify();
                        }),
                    )
                }))
                .into_any_element()
        } else {
            let rows_ref = rows_arc.clone();
            div()
                .w_full()
                .h(px(list_h))
                .bg(c(t.bg_base))
                .overflow_hidden()
                .child(
                    uniform_list(
                        "xref-mod-list",
                        count,
                        move |range: Range<usize>, _w, _cx| {
                            let pal = theme::p();
                            let mut out = Vec::with_capacity(range.len());
                            for i in range {
                                let Some(r) = rows_ref.get(i) else {
                                    continue;
                                };
                                let active = i == sel_idx;
                                let target = r.target_va;
                                let ent = entity.clone();
                                let detail_display = if r.detail.trim().eq_ignore_ascii_case(r.context.trim()) {
                                    "—".to_string()
                                } else {
                                    end_truncate(r.detail.trim(), 46)
                                };
                                let ctx_display = end_truncate(&r.context, 24);
                                let addr_display = format_modal_va(target);

                                let row = div()
                                    .id(("xref-mod-row", i))
                                    .h(px(XREF_ROW_H))
                                    .w_full()
                                    .px(px(14.0))
                                    .bg(if active {
                                        c(pal.bg_selected)
                                    } else if i % 2 == 1 {
                                        c(pal.bg_row_alt)
                                    } else {
                                        c(pal.bg_base)
                                    })
                                    .border_l_2()
                                    .border_color(if active {
                                        c(PRIMARY_CTA_BG)
                                    } else {
                                        ca(pal.border, 0)
                                    })
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(10.5))
                                    .cursor_pointer()
                                    .hover(|s| {
                                        s.bg(if active {
                                            c(pal.bg_selected)
                                        } else {
                                            c(pal.bg_hover)
                                        })
                                    })
                                    .on_mouse_down(MouseButton::Left, move |_ev, window, cx| {
                                        ent.update(cx, |this, cx| {
                                            this.close_modal(window, cx);
                                            this.jump_to_va(target, true, cx);
                                        });
                                    })
                                    .child(
                                        div()
                                            .w(px(dir_col_w))
                                            .flex_shrink_0()
                                            .text_size(px(9.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if r.dir == "TO" {
                                                c(pal.accent_warm)
                                            } else {
                                                c(pal.accent)
                                            })
                                            .child(r.dir),
                                    )
                                    .child(
                                        div()
                                            .w(px(kind_col_w))
                                            .flex_shrink_0()
                                            .py(px(1.0))
                                            .text_center()
                                            .rounded(px(3.0))
                                            .bg(ca(r.kind_col, 0x22))
                                            .text_size(px(9.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(c(r.kind_col))
                                            .child(r.kind_label),
                                    )
                                    .child(
                                        div()
                                            .w(px(va_col_w))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .text_color(c(pal.syn_address))
                                            .child(addr_display),
                                    )
                                    .child(
                                        div()
                                            .w(px(fn_col_w))
                                            .flex_shrink_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_color(c(pal.syn_symbol))
                                            .child(ctx_display),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_color(c(pal.text_secondary))
                                            .child(detail_display),
                                    );
                                out.push(row);
                            }
                            out
                        },
                    )
                    .track_scroll(scroll_handle)
                    .h(px(list_h))
                    .w_full(),
                )
                .into_any_element()
        })
        .child(
            div()
                .h(px(32.0))
                .px(px(14.0))
                .flex_shrink_0()
                .bg(c(t.bg_surface))
                .border_t_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(render_keycap("Up/Down"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("select"),
                        )
                        .child(div().w(px(6.0)))
                        .child(render_keycap("Enter"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("jump"),
                        )
                        .child(div().w(px(6.0)))
                        .child(render_keycap("Esc"))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("close"),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child("Click any row to navigate"),
                ),
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReportSeverity {
    Notice,
    Error,
    Crash,
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    if wlen == 0 || wlen > bytes.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(word) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + wlen;
        let after_ok = after_idx == bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn classify_error_report(title: &str, cause: &str, details: &str) -> ReportSeverity {
    let title_low = title.to_ascii_lowercase();
    let combined = format!("{title_low} {}", cause.to_ascii_lowercase());
    let details_low = details.to_ascii_lowercase();

    let is_notice = combined.contains("unsupported")
        || combined.contains("not an executable")
        || combined.contains("not elf/pe/mach-o")
        || combined.contains("source text")
        || combined.contains("c header")
        || combined.contains("decompiled c")
        || combined.contains("no binary")
        || combined.contains("unrecognized format");
    if is_notice {
        return ReportSeverity::Notice;
    }

    let is_crash = title_low.contains("recovered crash")
        || title_low.contains("crash report")
        || combined.contains("recovered crash")
        || combined.contains("crash report")
        || combined.contains("unhandled crash")
        || combined.contains("application crash")
        || combined.contains("fatal crash")
        || contains_ascii_word(&combined, "crashed")
        || contains_ascii_word(&combined, "panic")
        || contains_ascii_word(&combined, "panicked")
        || combined.contains("sigsegv")
        || combined.contains("sigabrt")
        || combined.contains("access violation")
        || combined.contains("unhandled exception")
        || details_low.contains("stack backtrace:");
    if is_crash {
        ReportSeverity::Crash
    } else {
        ReportSeverity::Error
    }
}

fn render_error_report_modal(
    title: &str,
    cause: &str,
    details: &str,
    log_path: Option<&str>,
    body_budget_h: f32,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let severity = classify_error_report(title, cause, details);
    let (accent_col, banner_heading, details_heading) = match severity {
        ReportSeverity::Notice => (t.status_warn, "Unsupported Input", "Details"),
        ReportSeverity::Error => (t.status_err, "Error Summary", "Diagnostic Details"),
        ReportSeverity::Crash => (
            t.status_err,
            "Recovered Crash",
            "Diagnostic Details & Stack Trace",
        ),
    };

    let clean_cause = strip_inline_backticks(cause);
    let clean_details_lines: Vec<String> = details
        .lines()
        .take(120)
        .map(strip_inline_backticks)
        .collect();
    let has_details = clean_details_lines.iter().any(|l| !l.trim().is_empty());

    let full_report = format!(
        "Title: {title}\nCause: {clean_cause}\nLog: {}\n\n{}",
        log_path.unwrap_or("(not written)"),
        strip_inline_backticks(details)
    );

    let log_str_owned = log_path.map(str::to_string);
    let log_exists = log_str_owned
        .as_deref()
        .is_some_and(|p| std::path::Path::new(p).exists());
    let log_open_path = log_str_owned.clone();
    let log_footer_label = match log_str_owned.as_deref() {
        Some(p) => format!("Log: {}", middle_truncate(p, 42)),
        None => "Session state preserved".to_string(),
    };

    let details_max_h = (body_budget_h - 190.0).clamp(96.0, 260.0);
    // Estimate wrapped monospace lines (~72 chars/line inside the 620px card) so short
    // diagnostic summaries auto-size cleanly without Taffy clipping wrapped rows inside
    // an overflow_y_scroll() container, while long stack traces get an explicit scroll box.
    let est_detail_lines: usize = clean_details_lines
        .iter()
        .map(|l| l.chars().count().max(1).div_ceil(72))
        .sum();
    let est_detail_h = (est_detail_lines as f32) * 16.5 + 24.0;
    let details_needs_scroll = est_detail_h > details_max_h;

    let mut body_box = div()
        .id("err-modal-body-scroll")
        .w_full()
        .min_w_0()
        .px(px(16.0))
        .py(px(14.0))
        .flex()
        .flex_col()
        .gap(px(12.0));
    if !has_details && clean_cause.len() > 420 {
        body_box = body_box.max_h(px((body_budget_h - 48.0).max(120.0))).overflow_y_scroll();
    }

    div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .child(
            body_box
                // Summary / Cause banner
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .flex_shrink_0()
                        .px(px(12.0))
                        .py(px(10.0))
                        .bg(ca(accent_col, 0x16))
                        .border_1()
                        .border_color(ca(accent_col, 0x66))
                        .border_l_2()
                        .rounded(px(CONTROL_RADIUS))
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(accent_col))
                                .child(banner_heading),
                        )
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .font_family(theme::FONT_UI)
                                .text_size(px(12.0))
                                .text_color(c(t.text_primary))
                                .child(clean_cause),
                        ),
                )
                // Diagnostic details box
                .children(has_details.then(|| {
                    let lines_col = div()
                        .w_full()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .children(clean_details_lines.into_iter().map(|line| {
                            if let Some((k, v)) = line.split_once(": ")
                                && !k.is_empty()
                                && k.len() <= 20
                                && k.chars().filter(|&ch| ch == ' ').count() <= 1
                                && k.chars().all(|ch| {
                                    ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '_' | '-' | '/')
                                })
                            {
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_start()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_color(c(t.text_muted))
                                            .child(format!("{k}:")),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_color(c(t.text_secondary))
                                            .child(v.to_string()),
                                    )
                                    .into_any_element()
                            } else {
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .flex_shrink_0()
                                    .text_color(c(t.text_secondary))
                                    .child(if line.is_empty() {
                                        " ".to_string()
                                    } else {
                                        line
                                    })
                                    .into_any_element()
                            }
                        }));

                    let mut details_box = div()
                        .id("err-details-scroll")
                        .w_full()
                        .min_w_0()
                        .flex_shrink_0()
                        .p(px(10.0))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .rounded(px(CONTROL_RADIUS));
                    if details_needs_scroll {
                        details_box = details_box.h(px(details_max_h)).overflow_y_scroll();
                    }

                    div()
                        .w_full()
                        .min_w_0()
                        .flex_shrink_0()
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::MEDIUM)
                                .text_size(px(10.5))
                                .text_color(c(t.text_muted))
                                .child(details_heading),
                        )
                        .child(details_box.child(lines_col))
                })),
        )
        .child(
            modal_footer_bar()
                .justify_between()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family(if log_str_owned.is_some() {
                            theme::FONT_MONO
                        } else {
                            theme::FONT_UI
                        })
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(log_footer_label),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(7.0))
                        .children(log_exists.then(|| {
                            let path_for_open = log_open_path.unwrap_or_default();
                            modal_secondary_btn(
                                "err-open-log-btn",
                                "Open Log",
                                true,
                                cx.listener(move |this, _ev, _w, cx| {
                                    if let Err(err) = reveal_file_in_explorer(&path_for_open) {
                                        this.set_status(
                                            format!("Unable to open log folder: {err}"),
                                            true,
                                            cx,
                                        );
                                    }
                                }),
                            )
                        }))
                        .child(modal_secondary_btn(
                            "err-copy-btn",
                            "Copy Report",
                            true,
                            cx.listener(move |this, _ev, _w, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    full_report.clone(),
                                ));
                                this.set_status("Copied diagnostic report to clipboard", false, cx);
                            }),
                        ))
                        .child(modal_primary_btn(
                            "err-dismiss-btn",
                            "Dismiss",
                            true,
                            cx.listener(|this, _ev, window, cx| {
                                this.close_modal(window, cx);
                            }),
                        )),
                ),
        )
}

fn render_sigmaker_modal(
    ws: &VoidWorkspace,
    hint: &str,
    body_budget_h: f32,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let pat = ws.state.sigmaker_pattern.clone();
    let has_pat = !pat.trim().is_empty();
    let pat_copy = pat.clone();
    let pat_scan = pat.clone();
    let matches = ws.state.sigmaker_matches;

    let (unique_col, status_text) = if !has_pat || matches == 0 {
        (t.status_err, "No matches in image".to_string())
    } else if matches == 1 {
        (t.status_ok, "Unique · 1 match".to_string())
    } else {
        (
            t.status_warn,
            format!("Ambiguous · {matches} {}", pluralize(matches, "match", "matches")),
        )
    };

    let pat_max_h = (body_budget_h - 140.0).clamp(64.0, 180.0);

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .child(
            div()
                .px(px(16.0))
                .py(px(14.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.5))
                        .text_color(c(t.text_secondary))
                        .child(hint.to_string()),
                )
                .child({
                    let sig_text = if has_pat {
                        pat
                    } else {
                        ws.state
                            .sigmaker_error
                            .as_deref()
                            .map(strip_inline_backticks)
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| {
                                "Unable to build a valid signature at the current virtual address."
                                    .to_string()
                            })
                    };
                    let mut sig_box = div()
                        .id("sig-pattern-scroll")
                        .w_full()
                        .min_w_0()
                        .p(px(11.0))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .rounded(px(CONTROL_RADIUS))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(if has_pat {
                            c(t.syn_immediate)
                        } else {
                            c(t.text_muted)
                        });
                    if sig_text.len() > 280 {
                        sig_box = sig_box.h(px(pat_max_h)).overflow_y_scroll();
                    }
                    sig_box.child(sig_text)
                }),
        )
        .child(
            modal_footer_bar()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .px(px(8.0))
                        .py(px(2.5))
                        .rounded(px(CONTROL_RADIUS))
                        .bg(ca(unique_col, 0x1A))
                        .border_1()
                        .border_color(ca(unique_col, 0x55))
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(10.5))
                        .text_color(c(unique_col))
                        .child(status_text),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(7.0))
                        .child(modal_secondary_btn(
                            "sig-close-btn",
                            "Close",
                            true,
                            cx.listener(|this, _ev, window, cx| {
                                this.close_modal(window, cx);
                            }),
                        ))
                        .child(modal_secondary_btn(
                            "sig-copy-btn",
                            "Copy Pattern",
                            has_pat,
                            cx.listener(move |this, _ev, window, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(pat_copy.clone()));
                                this.set_status("Copied AOB signature to clipboard", false, cx);
                                this.close_modal(window, cx);
                            }),
                        ))
                        .child(modal_primary_btn(
                            "sig-scan-btn",
                            "Scan in Drawer",
                            has_pat,
                            cx.listener(move |this, _ev, window, cx| {
                                this.close_modal(window, cx);
                                this.state.show_bottom = true;
                                this.state.bottom_tab = BottomTab::AobSearch;
                                this.state.search_mode = SearchMode::Aob;
                                this.state.aob_input.set_value(pat_scan.clone());
                                this.start_aob_scan(pat_scan.clone(), cx);
                            }),
                        )),
                ),
        )
}

// ---------------------------------------------------------------------------
// Shared modal primitives (reused by update_modal.rs)
// ---------------------------------------------------------------------------

pub(crate) fn modal_footer_bar() -> gpui::Div {
    let t = theme::p();
    div()
        .px(px(16.0))
        .py(px(10.0))
        .flex_shrink_0()
        .bg(c(t.bg_surface))
        .border_t_1()
        .border_color(c(t.border_subtle))
        .flex()
        .items_center()
}

pub(crate) fn modal_secondary_btn(
    id: &'static str,
    label: &str,
    enabled: bool,
    on_click: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
) -> gpui::Stateful<gpui::Div> {
    let t = theme::p();
    let base = div()
        .id(id)
        .h(px(28.0))
        .px(px(12.0))
        .flex_shrink_0()
        .rounded(px(CONTROL_RADIUS))
        .bg(if enabled {
            c(t.bg_elevated)
        } else {
            c(t.bg_base)
        })
        .border_1()
        .border_color(if enabled {
            c(t.border)
        } else {
            c(t.border_subtle)
        })
        .flex()
        .items_center()
        .justify_center()
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(11.5))
        .text_color(if enabled {
            c(t.text_secondary)
        } else {
            c(t.text_muted)
        })
        .whitespace_nowrap()
        .child(label.to_string());

    if enabled {
        base.cursor_pointer()
            .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
            .on_mouse_down(MouseButton::Left, on_click)
    } else {
        base
    }
}

pub(crate) fn modal_primary_btn(
    id: &'static str,
    label: &str,
    enabled: bool,
    on_click: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
) -> gpui::Stateful<gpui::Div> {
    let t = theme::p();
    let base = div()
        .id(id)
        .h(px(28.0))
        .px(px(14.0))
        .flex_shrink_0()
        .rounded(px(CONTROL_RADIUS))
        .bg(if enabled {
            c(PRIMARY_CTA_BG)
        } else {
            c(t.bg_elevated)
        })
        .border_1()
        .border_color(if enabled {
            ca(PRIMARY_CTA_BORDER, 0x55)
        } else {
            c(t.border_subtle)
        })
        .flex()
        .items_center()
        .justify_center()
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::SEMIBOLD)
        .text_size(px(11.5))
        .text_color(if enabled {
            c(0xFFFFFF)
        } else {
            c(t.text_muted)
        })
        .whitespace_nowrap()
        .child(label.to_string());

    if enabled {
        base.cursor_pointer()
            .hover(|s| s.bg(c(PRIMARY_CTA_HOVER)))
            .on_mouse_down(MouseButton::Left, on_click)
    } else {
        base
    }
}

pub(crate) fn render_vector_checkbox(checked: bool) -> impl IntoElement {
    let t = theme::p();
    div()
        .w(px(15.0))
        .h(px(15.0))
        .flex_shrink_0()
        .rounded(px(3.5))
        .bg(if checked {
            c(PRIMARY_CTA_BG)
        } else {
            c(t.bg_surface)
        })
        .border_1()
        .border_color(if checked {
            ca(PRIMARY_CTA_BORDER, 0x80)
        } else {
            c(t.border)
        })
        .flex()
        .items_center()
        .justify_center()
        .children(checked.then(|| render_check_glyph(0xFFFFFF, 9.5, 1.6)))
}

pub(crate) fn render_check_glyph(color_hex: u32, size_px: f32, stroke_px: f32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut p = PathBuilder::stroke(px(stroke_px));
            p.move_to(point(px(x0 + w * 0.14), px(y0 + h * 0.54)));
            p.line_to(point(px(x0 + w * 0.40), px(y0 + h * 0.80)));
            p.line_to(point(px(x0 + w * 0.86), px(y0 + h * 0.22)));
            if let Ok(path) = p.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
    .flex_shrink_0()
}

pub(crate) fn render_spinner_glyph(color_hex: u32, size_px: f32) -> impl IntoElement {
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed().as_secs_f32();
    let base = elapsed * std::f32::consts::TAU * 1.15;
    let fg = c(color_hex);
    let track = ca(color_hex, 0x36);

    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let cx_p = x0 + w * 0.5;
            let cy_p = y0 + h * 0.5;
            let r = (w.min(h) * 0.5) - 1.3;

            let mut bg_ring = PathBuilder::stroke(px(1.4));
            let ring_steps = 20;
            for i in 0..=ring_steps {
                let a = (i as f32 / ring_steps as f32) * std::f32::consts::TAU;
                let pt = point(px(cx_p + r * a.cos()), px(cy_p + r * a.sin()));
                if i == 0 {
                    bg_ring.move_to(pt);
                } else {
                    bg_ring.line_to(pt);
                }
            }
            if let Ok(path) = bg_ring.build() {
                window.paint_path(path, track);
            }

            let sweep = std::f32::consts::TAU * 0.68;
            let arc_steps = 16;
            let mut arc = PathBuilder::stroke(px(1.5));
            for i in 0..=arc_steps {
                let a = base + (i as f32 / arc_steps as f32) * sweep;
                let pt = point(px(cx_p + r * a.cos()), px(cy_p + r * a.sin()));
                if i == 0 {
                    arc.move_to(pt);
                } else {
                    arc.line_to(pt);
                }
            }
            if let Ok(path) = arc.build() {
                window.paint_path(path, fg);
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
    .flex_shrink_0()
}

pub(crate) fn render_close_x_glyph(color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut p1 = PathBuilder::stroke(px(1.3));
            p1.move_to(point(px(x0 + 0.5), px(y0 + 0.5)));
            p1.line_to(point(px(x0 + w - 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p1.build() {
                window.paint_path(path, col);
            }

            let mut p2 = PathBuilder::stroke(px(1.3));
            p2.move_to(point(px(x0 + w - 0.5), px(y0 + 0.5)));
            p2.line_to(point(px(x0 + 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p2.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(9.0))
    .h(px(9.0))
    .flex_shrink_0()
}

fn render_keycap(label: &str) -> impl IntoElement {
    let t = theme::p();
    div()
        .px(px(5.0))
        .py(px(1.0))
        .flex_shrink_0()
        .rounded(px(3.0))
        .bg(c(t.bg_elevated))
        .border_1()
        .border_color(c(t.border))
        .font_family(theme::FONT_MONO)
        .text_size(px(9.5))
        .text_color(c(t.text_secondary))
        .whitespace_nowrap()
        .child(label.to_string())
}

fn render_shortcut_keycaps(shortcut: &str) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(px(3.0))
        .children(
            shortcut
                .split('+')
                .filter(|part| !part.is_empty())
                .map(render_keycap),
        )
}

fn modal_elevation_shadow() -> Vec<BoxShadow> {
    vec![
        BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.56),
            offset: point(px(0.0), px(16.0)),
            blur_radius: px(40.0),
            spread_radius: px(-4.0),
        },
        BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.32),
            offset: point(px(0.0), px(4.0)),
            blur_radius: px(12.0),
            spread_radius: px(0.0),
        },
    ]
}

pub(crate) fn format_modal_va(va: u64) -> String {
    if va > 0xFFFF_FFFF {
        format!("0x{va:X}")
    } else {
        format!("0x{va:08X}")
    }
}

pub(crate) fn end_truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars <= 1 {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('\u{2026}');
    out
}

pub(crate) fn middle_truncate(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars <= 5 {
        return s.to_string();
    }
    let head = (max_chars - 1) * 2 / 5;
    let tail = (max_chars - 1).saturating_sub(head);
    let mut out = String::with_capacity(max_chars + 4);
    for &ch in &chars[..head] {
        out.push(ch);
    }
    out.push('\u{2026}');
    for &ch in &chars[chars.len() - tail..] {
        out.push(ch);
    }
    out
}

pub(crate) fn strip_inline_backticks(s: &str) -> String {
    if !s.contains('`') {
        return s.to_string();
    }
    s.replace('`', "")
}

fn pluralize<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

fn reveal_file_in_explorer(path: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer.exe")
            .arg(format!("/select,{path}"))
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()?;
        Ok(())
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let dir = std::path::Path::new(path)
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        std::process::Command::new("xdg-open").arg(dir).spawn()?;
        Ok(())
    }
}
