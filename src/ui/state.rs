use std::sync::Arc;

use crossbeam_channel::Receiver;
use gpui::{FocusHandle, UniformListScrollHandle};
use rustc_hash::FxHashMap;

use void_reverse::core::types::{
    AnalysisProgress, AnalysisResult, AobMatch, BasicBlock, EdgeKind, FunctionInfo,
    Instruction, ProjectAnnotations, StringEntry, SymbolInfo,
};
use void_reverse::decompiler::DecompiledFunction;
use crate::ui::text_input::TextInputState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Overview,
    Split,
    Disasm,
    Decompile,
    Graph,
    Hex,
}

impl ViewMode {
    pub fn label(self) -> &'static str {
        match self {
            ViewMode::Overview => "Overview",
            ViewMode::Split => "Split",
            ViewMode::Disasm => "Disasm",
            ViewMode::Decompile => "Decompile",
            ViewMode::Graph => "Graph",
            ViewMode::Hex => "Hex",
        }
    }

    pub const ALL: [ViewMode; 6] = [
        ViewMode::Overview,
        ViewMode::Split,
        ViewMode::Disasm,
        ViewMode::Decompile,
        ViewMode::Graph,
        ViewMode::Hex,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarTab {
    Functions,
    Exports,
    Imports,
    Strings,
    Sections,
}

impl SidebarTab {
    pub fn label(self) -> &'static str {
        match self {
            SidebarTab::Functions => "Funcs",
            SidebarTab::Exports => "Exp",
            SidebarTab::Imports => "Imp",
            SidebarTab::Strings => "Str",
            SidebarTab::Sections => "Sec",
        }
    }

    pub const ALL: [SidebarTab; 5] = [
        SidebarTab::Functions,
        SidebarTab::Exports,
        SidebarTab::Imports,
        SidebarTab::Strings,
        SidebarTab::Sections,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortField {
    Va,
    Name,
    Size,
    Xrefs,
}

impl SortField {
    pub fn label(self) -> &'static str {
        match self {
            SortField::Va => "VA",
            SortField::Name => "Name",
            SortField::Size => "Size",
            SortField::Xrefs => "XREFs",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BottomTab {
    AobSearch,
    Bookmarks,
    Patches,
    Log,
}

impl BottomTab {
    pub fn label(self) -> &'static str {
        match self {
            BottomTab::AobSearch => "AOB / Search",
            BottomTab::Bookmarks => "Bookmarks",
            BottomTab::Patches => "Patches",
            BottomTab::Log => "Log",
        }
    }

    pub const ALL: [BottomTab; 4] = [
        BottomTab::AobSearch,
        BottomTab::Bookmarks,
        BottomTab::Patches,
        BottomTab::Log,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    None,
    GoTo,
    Rename(u64),
    Comment(u64),
    AobScan,
    CommandPalette,
    PatchBytes(u64),
}

#[derive(Debug, Clone)]
pub enum DisasmRow {
    FuncHeader {
        va: u64,
        name: String,
        size: u64,
        xref_count: usize,
    },
    Insn {
        va: u64,
        insn: Instruction,
        is_target: bool,
    },
}

#[derive(Debug, Clone)]
pub struct GraphNodeLayout {
    pub block: BasicBlock,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

#[derive(Debug, Clone)]
pub struct GraphEdgeLayout {
    pub from_x: f32,
    pub from_y: f32,
    pub to_x: f32,
    pub to_y: f32,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub binary_path: Option<String>,
    pub view: Option<ViewMode>,
    pub tab: Option<SidebarTab>,
    pub drawer: Option<BottomTab>,
    pub aob: Option<String>,
    pub modal: Option<ActiveModal>,
    pub func: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GraphLayout {
    pub function_va: u64,
    pub nodes: Vec<GraphNodeLayout>,
    pub edges: Vec<GraphEdgeLayout>,
    pub total_width: f32,
    pub total_height: f32,
}

#[derive(Debug, Clone)]
pub struct RecentBinary {
    pub path: String,
    pub name: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub enum BgEvent {
    AnalysisProgress(AnalysisProgress),
    AnalysisFinished(Result<Arc<AnalysisResult>, String>),
    AobFinished(Result<Vec<AobMatch>, String>),
    ExportFinished(Result<(String, usize, u64), String>),
}

pub struct WorkspaceState {
    pub analysis: Option<Arc<AnalysisResult>>,
    pub annotations: ProjectAnnotations,
    pub project_path: Option<String>,
    pub dirty_project: bool,

    // Background task progress
    pub is_analyzing: bool,
    pub progress: Option<AnalysisProgress>,
    pub bg_rx: Option<Receiver<BgEvent>>,
    pub status_banner: Option<(String, bool)>, // (message, is_error)
    pub export_progress: Option<(f32, String)>,

    // Navigation & selection
    pub view_mode: ViewMode,
    pub current_va: u64,
    pub selected_func_va: Option<u64>,
    pub nav_back: Vec<u64>,
    pub nav_forward: Vec<u64>,

    // Panels visibility
    pub show_sidebar: bool,
    pub show_inspector: bool,
    pub show_bottom: bool,
    pub show_bytes_in_disasm: bool,

    // Sidebar state
    pub sidebar_tab: SidebarTab,
    pub sort_field: SortField,
    pub sort_asc: bool,
    pub sidebar_filter: TextInputState,
    pub filtered_func_indices: Vec<usize>,
    pub filtered_export_indices: Vec<usize>,
    pub filtered_import_indices: Vec<usize>,
    pub filtered_string_indices: Vec<usize>,
    pub sidebar_scroll: UniformListScrollHandle,

    // Disasm & Decompile caches
    pub disasm_rows: Vec<DisasmRow>,
    pub disasm_scroll: UniformListScrollHandle,
    pub decompile_cache: FxHashMap<u64, DecompiledFunction>,
    pub active_decompiled: Option<DecompiledFunction>,
    pub decompile_scroll: UniformListScrollHandle,
    pub highlighted_decompile_line: Option<usize>,

    // Graph state
    pub graph_layout: Option<GraphLayout>,
    pub graph_pan_x: f32,
    pub graph_pan_y: f32,
    pub graph_zoom: f32,
    pub graph_dragging: bool,
    pub graph_drag_last: Option<(f32, f32)>,
    pub graph_selected_block: Option<usize>,

    // Hex view state
    pub hex_scroll: UniformListScrollHandle,
    pub hex_selected_offset: Option<usize>,

    // Bottom drawer state
    pub bottom_tab: BottomTab,
    pub aob_input: TextInputState,
    pub aob_matches: Vec<AobMatch>,
    pub aob_scanning: bool,
    pub bottom_scroll: UniformListScrollHandle,

    // Modals & Inputs
    pub modal: ActiveModal,
    pub modal_input: TextInputState,
    pub recent_files: Vec<RecentBinary>,
    pub root_focus: FocusHandle,
    pub pending_launch: Option<LaunchOptions>,
}

impl WorkspaceState {
    pub fn display_func_name<'a>(&'a self, f: &'a FunctionInfo) -> &'a str {
        self.annotations
            .renames
            .get(&f.va)
            .map(String::as_str)
            .unwrap_or(f.name.as_str())
    }

    pub fn display_symbol_name<'a>(&'a self, s: &'a SymbolInfo) -> &'a str {
        self.annotations
            .renames
            .get(&s.va)
            .map(String::as_str)
            .or(s.demangled.as_deref())
            .unwrap_or(s.name.as_str())
    }

    pub fn resolve_name_at_va(&self, va: u64) -> Option<String> {
        if let Some(name) = self.annotations.renames.get(&va) {
            return Some(name.clone());
        }
        let analysis = self.analysis.as_ref()?;
        if let Some(f) = analysis.functions.iter().find(|f| f.va == va) {
            return Some(f.name.clone());
        }
        if let Some(s) = analysis.image.exports.iter().find(|s| s.va == va) {
            return Some(s.demangled.clone().unwrap_or_else(|| s.name.clone()));
        }
        if let Some(p) = analysis.image.plt_stubs.iter().find(|p| p.stub_va == va) {
            return Some(p.name.clone());
        }
        None
    }

    pub fn string_at_va(&self, va: u64) -> Option<&StringEntry> {
        let analysis = self.analysis.as_ref()?;
        let &idx = analysis.string_by_va.get(&va)?;
        analysis.strings.get(idx)
    }

    pub fn recompute_sidebar_filter(&mut self) {
        self.filtered_func_indices.clear();
        self.filtered_export_indices.clear();
        self.filtered_import_indices.clear();
        self.filtered_string_indices.clear();

        let Some(analysis) = &self.analysis else {
            return;
        };
        let q = self.sidebar_filter.value.trim().to_ascii_lowercase();
        let hex_q = q.strip_prefix("0x").unwrap_or(&q);

        // Functions
        for (i, f) in analysis.functions.iter().enumerate() {
            if q.is_empty() {
                self.filtered_func_indices.push(i);
            } else {
                let name = self.display_func_name(f).to_ascii_lowercase();
                let va_hex = format!("{:x}", f.va);
                if name.contains(&q) || va_hex.contains(hex_q) {
                    self.filtered_func_indices.push(i);
                }
            }
        }
        let sort_field = self.sort_field;
        let sort_asc = self.sort_asc;
        let renames = &self.annotations.renames;
        self.filtered_func_indices.sort_by(|&a, &b| {
            let fa = &analysis.functions[a];
            let fb = &analysis.functions[b];
            let ord = match sort_field {
                SortField::Va => fa.va.cmp(&fb.va),
                SortField::Size => fa.size.cmp(&fb.size),
                SortField::Xrefs => fa.callers.len().cmp(&fb.callers.len()),
                SortField::Name => {
                    let na = renames.get(&fa.va).unwrap_or(&fa.name);
                    let nb = renames.get(&fb.va).unwrap_or(&fb.name);
                    na.to_ascii_lowercase().cmp(&nb.to_ascii_lowercase())
                }
            };
            if sort_asc { ord } else { ord.reverse() }
        });

        // Exports
        for (i, s) in analysis.image.exports.iter().enumerate() {
            if q.is_empty() {
                self.filtered_export_indices.push(i);
            } else {
                let name = self.display_symbol_name(s).to_ascii_lowercase();
                let va_hex = format!("{:x}", s.va);
                if name.contains(&q) || va_hex.contains(hex_q) {
                    self.filtered_export_indices.push(i);
                }
            }
        }
        self.filtered_export_indices.sort_by(|&a, &b| {
            let sa = &analysis.image.exports[a];
            let sb = &analysis.image.exports[b];
            let ord = match sort_field {
                SortField::Va => sa.va.cmp(&sb.va),
                SortField::Size => sa.size.cmp(&sb.size),
                SortField::Xrefs => analysis
                    .xrefs_to
                    .get(&sa.va)
                    .map_or(0, Vec::len)
                    .cmp(&analysis.xrefs_to.get(&sb.va).map_or(0, Vec::len)),
                SortField::Name => {
                    let na = renames
                        .get(&sa.va)
                        .map(String::as_str)
                        .or(sa.demangled.as_deref())
                        .unwrap_or(&sa.name);
                    let nb = renames
                        .get(&sb.va)
                        .map(String::as_str)
                        .or(sb.demangled.as_deref())
                        .unwrap_or(&sb.name);
                    na.to_ascii_lowercase().cmp(&nb.to_ascii_lowercase())
                }
            };
            if sort_asc { ord } else { ord.reverse() }
        });

        // Imports
        for (i, s) in analysis.image.imports.iter().enumerate() {
            if q.is_empty() {
                self.filtered_import_indices.push(i);
            } else {
                let name = s.name.to_ascii_lowercase();
                let lib = s.library.as_deref().unwrap_or("").to_ascii_lowercase();
                if name.contains(&q) || lib.contains(&q) {
                    self.filtered_import_indices.push(i);
                }
            }
        }
        self.filtered_import_indices.sort_by(|&a, &b| {
            let sa = &analysis.image.imports[a];
            let sb = &analysis.image.imports[b];
            let ord = match sort_field {
                SortField::Va => sa.va.cmp(&sb.va),
                SortField::Size => sa.size.cmp(&sb.size),
                SortField::Xrefs => analysis
                    .xrefs_to
                    .get(&sa.va)
                    .map_or(0, Vec::len)
                    .cmp(&analysis.xrefs_to.get(&sb.va).map_or(0, Vec::len)),
                SortField::Name => sa
                    .name
                    .to_ascii_lowercase()
                    .cmp(&sb.name.to_ascii_lowercase()),
            };
            if sort_asc { ord } else { ord.reverse() }
        });

        // Strings
        for (i, st) in analysis.strings.iter().enumerate() {
            if q.is_empty() {
                self.filtered_string_indices.push(i);
            } else {
                let val = st.value.to_ascii_lowercase();
                let va_hex = format!("{:x}", st.va);
                if val.contains(&q) || va_hex.contains(hex_q) {
                    self.filtered_string_indices.push(i);
                }
            }
        }
        self.filtered_string_indices.sort_by(|&a, &b| {
            let sa = &analysis.strings[a];
            let sb = &analysis.strings[b];
            let ord = match sort_field {
                SortField::Va => sa.va.cmp(&sb.va),
                SortField::Size => sa.value.len().cmp(&sb.value.len()),
                SortField::Xrefs => sa.xref_count.cmp(&sb.xref_count),
                SortField::Name => sa
                    .value
                    .to_ascii_lowercase()
                    .cmp(&sb.value.to_ascii_lowercase()),
            };
            if sort_asc { ord } else { ord.reverse() }
        });
    }

    pub fn build_disasm_rows_for_func(&mut self, func_va: u64) {
        self.disasm_rows.clear();
        let Some(analysis) = &self.analysis else {
            return;
        };
        let Some(func) = analysis.function_at(func_va) else {
            return;
        };
        let name = self.display_func_name(func).to_string();
        let xref_count = analysis
            .xrefs_to
            .get(&func.va)
            .map(|v| v.len())
            .unwrap_or(func.callers.len());
        self.disasm_rows.push(DisasmRow::FuncHeader {
            va: func.va,
            name,
            size: func.size,
            xref_count,
        });
        if let Some(insns) = analysis.disasm_by_func.get(&func.va) {
            for insn in insns {
                let is_target = analysis
                    .xrefs_to
                    .get(&insn.va)
                    .is_some_and(|x| !x.is_empty());
                self.disasm_rows.push(DisasmRow::Insn {
                    va: insn.va,
                    insn: insn.clone(),
                    is_target,
                });
            }
        }
    }
}
