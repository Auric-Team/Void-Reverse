use std::sync::Arc;

use crossbeam_channel::Receiver;
use gpui::{FocusHandle, UniformListScrollHandle};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::ui::text_input::TextInputState;
use crate::ui::theme::ThemeId;
use void_reverse::core::types::{
    AnalysisProgress, AnalysisResult, AobMatch, BasicBlock, BinaryImage, BytePatch, EdgeKind,
    FunctionInfo, Instruction, ProjectAnnotations, StringEntry, SymbolInfo,
};
use void_reverse::decompiler::DecompiledFunction;
use void_reverse::updater::{
    CheckedUpdate, ReleaseInfo, StagedUpdate, UpdateBackend, UpdateCheckOutcome, UpdateCoordinator,
    UpdateProgress, UpdateStatus, UpdaterConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Overview,
    Split,
    Disasm,
    Decompile,
    Graph,
    CallGraph,
    Hex,
    Types,
}

impl ViewMode {
    pub fn label(self) -> &'static str {
        match self {
            ViewMode::Overview => "Overview",
            ViewMode::Split => "Split",
            ViewMode::Disasm => "Disasm",
            ViewMode::Decompile => "Decompile",
            ViewMode::Graph => "CFG",
            ViewMode::CallGraph => "Calls",
            ViewMode::Hex => "Hex",
            ViewMode::Types => "Types",
        }
    }

    pub const ALL: [ViewMode; 8] = [
        ViewMode::Overview,
        ViewMode::Split,
        ViewMode::Disasm,
        ViewMode::Decompile,
        ViewMode::Graph,
        ViewMode::CallGraph,
        ViewMode::Hex,
        ViewMode::Types,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarTab {
    Functions,
    Exports,
    Imports,
    Strings,
    Sections,
    Types,
    Names,
}

impl SidebarTab {
    pub fn label(self) -> &'static str {
        match self {
            SidebarTab::Functions => "Funcs",
            SidebarTab::Exports => "Exp",
            SidebarTab::Imports => "Imp",
            SidebarTab::Strings => "Str",
            SidebarTab::Sections => "Sec",
            SidebarTab::Types => "Types",
            SidebarTab::Names => "Names",
        }
    }

    pub const ALL: [SidebarTab; 7] = [
        SidebarTab::Functions,
        SidebarTab::Exports,
        SidebarTab::Imports,
        SidebarTab::Strings,
        SidebarTab::Sections,
        SidebarTab::Types,
        SidebarTab::Names,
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
    Xrefs,
    Bookmarks,
    Patches,
    Log,
    Console,
}

impl BottomTab {
    pub fn label(self) -> &'static str {
        match self {
            BottomTab::AobSearch => "Search",
            BottomTab::Xrefs => "XREFs",
            BottomTab::Bookmarks => "Bookmarks",
            BottomTab::Patches => "Patches",
            BottomTab::Log => "Log",
            BottomTab::Console => "Console",
        }
    }

    pub const ALL: [BottomTab; 6] = [
        BottomTab::AobSearch,
        BottomTab::Xrefs,
        BottomTab::Bookmarks,
        BottomTab::Patches,
        BottomTab::Log,
        BottomTab::Console,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchMode {
    Aob,
    Text,
    Immediate,
    Instruction,
}

impl SearchMode {
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            SearchMode::Aob => "AOB / Bytes",
            SearchMode::Text => "Text",
            SearchMode::Immediate => "Immediate",
            SearchMode::Instruction => "Instruction",
        }
    }

    pub const ALL: [SearchMode; 4] = [
        SearchMode::Aob,
        SearchMode::Text,
        SearchMode::Immediate,
        SearchMode::Instruction,
    ];
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct SearchResultRow {
    pub va: u64,
    pub section: String,
    pub func_name: String,
    pub preview: String,
    pub tag: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveMenu {
    None,
    File,
    Edit,
    Jump,
    Search,
    View,
    Analysis,
    Types,
    Options,
}

impl ActiveMenu {
    pub fn label(self) -> &'static str {
        match self {
            ActiveMenu::None => "",
            ActiveMenu::File => "File",
            ActiveMenu::Edit => "Edit",
            ActiveMenu::Jump => "Jump",
            ActiveMenu::Search => "Search",
            ActiveMenu::View => "View",
            ActiveMenu::Analysis => "Analysis",
            ActiveMenu::Types => "Types",
            ActiveMenu::Options => "Options",
        }
    }

    pub const BAR: [ActiveMenu; 8] = [
        ActiveMenu::File,
        ActiveMenu::Edit,
        ActiveMenu::Jump,
        ActiveMenu::Search,
        ActiveMenu::View,
        ActiveMenu::Analysis,
        ActiveMenu::Types,
        ActiveMenu::Options,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    None,
    GoTo,
    Xrefs(u64),
    Rename(u64),
    Comment(u64),
    Retype(u64),
    AddStruct,
    AobScan,
    TextSearch,
    CommandPalette,
    PatchBytes(u64),
    SigMaker(u64),
    Update,
    ErrorReport {
        title: String,
        cause: String,
        details: String,
        log_path: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragSplitter {
    None,
    Sidebar,
    SplitCenter,
    Inspector,
    BottomDrawer,
}

#[derive(Debug, Clone)]
pub struct LocalTypeField {
    pub name: String,
    pub ty: String,
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone)]
pub struct LocalTypeDef {
    pub name: String,
    pub kind: String, // "struct" | "enum" | "typedef"
    pub size: usize,
    pub align: usize,
    pub fields: Vec<LocalTypeField>,
    pub raw_c: String,
    pub builtin: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct StackSlotView {
    pub offset: i64,
    pub name: String,
    pub ty: String,
    pub size: usize,
    pub is_saved_reg: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavBandKind {
    Unexplored,
    Data,
    String,
    RegularFunc,
    ExportFunc,
    Thunk,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct NavBandBucket {
    pub start_va: u64,
    pub end_va: u64,
    pub kind: NavBandKind,
    pub section: String,
}

#[derive(Debug, Clone)]
pub enum UndoAction {
    Rename {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    Comment {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    Prototype {
        va: u64,
        prev: Option<String>,
        next: Option<String>,
    },
    PatchAdded {
        patch: BytePatch,
    },
    PatchRemoved {
        index: usize,
        patch: BytePatch,
    },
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

#[allow(dead_code)]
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
    pub theme: Option<ThemeId>,
    pub window_size: Option<(f32, f32)>,
    pub disable_auto_update: bool,
    pub disable_mcp_bridge: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct GraphLayout {
    pub function_va: u64,
    pub nodes: Vec<GraphNodeLayout>,
    pub edges: Vec<GraphEdgeLayout>,
    pub total_width: f32,
    pub total_height: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentBinary {
    pub path: String,
    pub name: String,
    pub summary: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct NameEntry {
    pub va: u64,
    pub name: String,
    pub tag: &'static str,
    pub is_custom: bool,
}

#[derive(Debug, Clone)]
pub struct ConsoleLine {
    pub is_cmd: bool,
    pub is_err: bool,
    pub text: String,
}

#[derive(Debug, Clone)]
pub enum BgEvent {
    AnalysisProgress(AnalysisProgress),
    AnalysisFinished(Result<Arc<AnalysisResult>, String>),
    AobFinished(Result<Vec<AobMatch>, String>),
    ExportProgress(f32, String),
    ExportFinished(Result<(String, usize, u64), String>),
    StatusToast(Result<String, String>),
    UpdateCheckFinished {
        outcome: UpdateCheckOutcome,
        manual: bool,
    },
    UpdateProgress {
        info: ReleaseInfo,
        progress: UpdateProgress,
    },
    UpdateStaged(Box<StagedUpdate>),
    UpdateError {
        message: String,
        retryable: bool,
        rate_limit_reset_unix: Option<u64>,
        manual: bool,
    },
    WorkerPanic {
        task: String,
        cause: String,
        details: String,
        log_path: Option<String>,
    },
}

pub struct WorkspaceState {
    pub analysis: Option<Arc<AnalysisResult>>,
    pub original_image: Option<Arc<BinaryImage>>,
    pub annotations: ProjectAnnotations,
    pub project_path: Option<String>,
    pub pending_project_to_load: Option<(String, ProjectAnnotations)>,
    pub dirty_project: bool,

    // Theme & Workstation Layout Preferences
    pub theme: ThemeId,
    pub active_menu: ActiveMenu,
    pub show_sidebar: bool,
    pub show_inspector: bool,
    pub show_bottom: bool,
    pub show_nav_band: bool,
    pub show_bytes_in_disasm: bool,
    pub show_stack_delta: bool,
    pub sync_views: bool,
    pub demangle_names: bool,

    // Resizable pane dimensions
    pub sidebar_width: f32,
    pub inspector_width: f32,
    pub drawer_height: f32,
    pub split_ratio: f32,
    pub drag_splitter: DragSplitter,
    pub drag_origin_px: f32,
    pub drag_initial_val: f32,

    // Background task progress
    pub is_analyzing: bool,
    pub progress: Option<AnalysisProgress>,
    pub bg_rxs: Vec<Receiver<BgEvent>>,
    pub status_banner: Option<(String, bool)>,
    pub export_progress: Option<(f32, String)>,

    // Fast O(1) symbol lookup caches (rebuilt on analysis load)
    pub export_by_va: FxHashMap<u64, usize>,
    pub plt_by_va: FxHashMap<u64, usize>,
    pub plt_by_name: FxHashMap<String, u64>,

    // Navigation & selection
    pub view_mode: ViewMode,
    pub current_va: u64,
    pub selected_func_va: Option<u64>,
    pub nav_back: Vec<u64>,
    pub nav_forward: Vec<u64>,

    // Bidirectional Disasm <-> Decompile sync & token highlighting
    pub synced_vas: FxHashSet<u64>,
    pub selected_token: Option<String>,

    // IDA-style Navigation Band cache
    pub nav_band_min_va: u64,
    pub nav_band_max_va: u64,
    pub nav_band_buckets: Vec<NavBandBucket>,
    pub nav_band_hover: Option<(u64, String)>,

    // Sidebar state
    pub sidebar_tab: SidebarTab,
    pub sort_field: SortField,
    pub sort_asc: bool,
    pub sidebar_filter: TextInputState,
    pub filtered_func_indices: Vec<usize>,
    pub filtered_export_indices: Vec<usize>,
    pub filtered_import_indices: Vec<usize>,
    pub filtered_string_indices: Vec<usize>,
    pub filtered_name_entries: Vec<NameEntry>,
    pub sidebar_scroll: UniformListScrollHandle,

    // Disasm & Decompile caches
    pub disasm_rows: Vec<DisasmRow>,
    pub disasm_scroll: UniformListScrollHandle,
    pub decompile_cache: FxHashMap<u64, DecompiledFunction>,
    pub active_decompiled: Option<DecompiledFunction>,
    pub decompile_scroll: UniformListScrollHandle,
    pub highlighted_decompile_line: Option<usize>,

    // User prototypes & local types (synced with core TypeDb when wired)
    pub custom_prototypes: FxHashMap<u64, String>,
    pub local_types: Vec<LocalTypeDef>,
    pub selected_type_index: usize,
    pub types_filter: TextInputState,

    // Undo / Redo history
    pub undo_stack: Vec<UndoAction>,
    pub redo_stack: Vec<UndoAction>,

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

    // Bottom drawer & search state
    pub bottom_tab: BottomTab,
    pub search_mode: SearchMode,
    pub aob_input: TextInputState,
    pub aob_matches: Vec<AobMatch>,
    pub search_results: Vec<SearchResultRow>,
    pub aob_scanning: bool,
    pub bottom_scroll: UniformListScrollHandle,
    pub console_input: TextInputState,
    pub console_lines: Vec<ConsoleLine>,

    // Modals & Inputs
    pub modal: ActiveModal,
    pub modal_input: TextInputState,
    pub modal_selected_idx: usize,
    pub sigmaker_pattern: String,
    pub sigmaker_matches: usize,
    pub sigmaker_error: Option<String>,
    pub recent_files: Vec<RecentBinary>,
    pub root_focus: FocusHandle,
    pub pending_launch: Option<LaunchOptions>,

    // Auto-updater state
    pub updater_config: UpdaterConfig,
    pub update_backend: UpdateBackend,
    pub update_status: UpdateStatus,
    pub update_busy: bool,
    pub checked_update: Option<CheckedUpdate>,
    pub staged_update: Option<StagedUpdate>,
    pub update_apply_on_exit_armed: bool,
    pub active_update_coordinator: Option<Arc<UpdateCoordinator>>,
}

impl WorkspaceState {
    pub fn display_func_name<'a>(&'a self, f: &'a FunctionInfo) -> &'a str {
        self.annotations
            .renames
            .get(&f.va)
            .map(String::as_str)
            .unwrap_or_else(|| f.display_name(self.demangle_names))
    }

    pub fn display_symbol_name<'a>(&'a self, s: &'a SymbolInfo) -> &'a str {
        if let Some(r) = self.annotations.renames.get(&s.va) {
            return r.as_str();
        }
        s.display_name(self.demangle_names)
    }

    pub fn calling_convention_label(&self) -> &'static str {
        let Some(analysis) = &self.analysis else {
            return "cdecl";
        };
        if let Some(fva) = self.selected_func_va
            && let Some(f) = analysis.function_at(fva)
            && !matches!(
                f.calling_convention,
                void_reverse::core::types::CallingConvention::Unknown
            )
        {
            return f.calling_convention.display_name();
        }
        analysis
            .image
            .arch
            .default_calling_convention(analysis.image.format)
            .display_name()
    }

    pub fn function_prototype(&self, func_va: u64) -> String {
        if let Some(proto) = self.annotations.func_prototypes.get(&func_va) {
            return proto.clone();
        }
        if let Some(proto) = self.custom_prototypes.get(&func_va) {
            return proto.clone();
        }
        if let Some(analysis) = &self.analysis
            && let Some(f) = analysis.function_at(func_va)
            && let Some(p) = &f.prototype
        {
            return p.clone();
        }
        if let Some(df) = &self.active_decompiled
            && df.va == func_va
            && !df.signature.trim().is_empty()
        {
            return df.signature.trim().to_string();
        }
        let name = self
            .resolve_name_at_va(func_va)
            .unwrap_or_else(|| format!("sub_{func_va:X}"));
        format!("int64_t {name}(void)")
    }

    pub fn sync_local_types_from_db(&mut self) {
        use void_reverse::core::types_db::TypeKind;
        let db = &self.annotations.types_db;
        let mut out = Vec::new();
        for entry in &db.entries {
            match &entry.kind {
                TypeKind::Struct {
                    fields,
                    size,
                    align,
                    ..
                } => {
                    let mapped: Vec<LocalTypeField> = fields
                        .iter()
                        .map(|f| LocalTypeField {
                            name: f.name.clone(),
                            ty: f.type_name.clone(),
                            offset: f.offset as usize,
                            size: f.size as usize,
                        })
                        .collect();
                    let raw_c = db
                        .format_c_decl(&entry.name)
                        .unwrap_or_else(|| format!("struct {} {{ /* {} bytes */ }};", entry.name, size));
                    out.push(LocalTypeDef {
                        name: entry.name.clone(),
                        kind: "struct".to_string(),
                        size: *size as usize,
                        align: (*align as usize).max(1),
                        fields: mapped,
                        raw_c,
                        builtin: entry.is_builtin,
                    });
                }
                TypeKind::Union {
                    fields,
                    size,
                    align,
                } => {
                    let mapped: Vec<LocalTypeField> = fields
                        .iter()
                        .map(|f| LocalTypeField {
                            name: f.name.clone(),
                            ty: f.type_name.clone(),
                            offset: f.offset as usize,
                            size: f.size as usize,
                        })
                        .collect();
                    let raw_c = db
                        .format_c_decl(&entry.name)
                        .unwrap_or_else(|| format!("union {} {{ /* {} bytes */ }};", entry.name, size));
                    out.push(LocalTypeDef {
                        name: entry.name.clone(),
                        kind: "union".to_string(),
                        size: *size as usize,
                        align: (*align as usize).max(1),
                        fields: mapped,
                        raw_c,
                        builtin: entry.is_builtin,
                    });
                }
                TypeKind::Enum {
                    underlying_size,
                    members,
                } => {
                    let mapped: Vec<LocalTypeField> = members
                        .iter()
                        .map(|(m, v)| LocalTypeField {
                            name: m.clone(),
                            ty: format!("= {v} (0x{:X})", *v as u64),
                            offset: 0,
                            size: *underlying_size as usize,
                        })
                        .collect();
                    let raw_c = db
                        .format_c_decl(&entry.name)
                        .unwrap_or_else(|| format!("enum {} {{ ... }};", entry.name));
                    out.push(LocalTypeDef {
                        name: entry.name.clone(),
                        kind: "enum".to_string(),
                        size: *underlying_size as usize,
                        align: (*underlying_size as usize).max(1),
                        fields: mapped,
                        raw_c,
                        builtin: entry.is_builtin,
                    });
                }
                TypeKind::Typedef { target } => {
                    let sz = db
                        .size_of(&entry.name)
                        .or_else(|| db.size_of(target))
                        .unwrap_or(0) as usize;
                    let al = db
                        .align_of(&entry.name)
                        .or_else(|| db.align_of(target))
                        .unwrap_or(1)
                        .max(1) as usize;
                    let raw_c = db
                        .format_c_decl(&entry.name)
                        .unwrap_or_else(|| format!("typedef {target} {};", entry.name));
                    out.push(LocalTypeDef {
                        name: entry.name.clone(),
                        kind: "typedef".to_string(),
                        size: sz,
                        align: al,
                        fields: vec![LocalTypeField {
                            name: entry.name.clone(),
                            ty: target.clone(),
                            offset: 0,
                            size: sz,
                        }],
                        raw_c,
                        builtin: entry.is_builtin,
                    });
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            // Put user-defined types first, then builtins alphabetically
            out.sort_by(|a, b| {
                a.builtin
                    .cmp(&b.builtin)
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            });
            self.local_types = out;
        }
    }

    pub fn resolve_name_at_va(&self, va: u64) -> Option<String> {
        if let Some(name) = self.annotations.renames.get(&va) {
            return Some(name.clone());
        }
        let analysis = self.analysis.as_ref()?;
        if let Some(&idx) = analysis.func_index_by_va.get(&va)
            && let Some(f) = analysis.functions.get(idx)
        {
            return Some(f.display_name(self.demangle_names).to_string());
        }
        if let Some(&idx) = self.export_by_va.get(&va)
            && let Some(s) = analysis.image.exports.get(idx)
        {
            return Some(if self.demangle_names {
                s.demangled.clone().unwrap_or_else(|| s.name.clone())
            } else {
                s.name.clone()
            });
        }
        if let Some(&idx) = self.plt_by_va.get(&va)
            && let Some(p) = analysis.image.plt_stubs.get(idx)
        {
            return Some(p.name.clone());
        }
        None
    }

    pub fn rebuild_symbol_caches(&mut self) {
        self.export_by_va.clear();
        self.plt_by_va.clear();
        self.plt_by_name.clear();
        let Some(analysis) = &self.analysis else {
            return;
        };
        for (i, s) in analysis.image.exports.iter().enumerate() {
            if s.va != 0 {
                self.export_by_va.entry(s.va).or_insert(i);
            }
        }
        for (i, p) in analysis.image.plt_stubs.iter().enumerate() {
            if p.stub_va != 0 {
                self.plt_by_va.entry(p.stub_va).or_insert(i);
                self.plt_by_name.entry(p.name.clone()).or_insert(p.stub_va);
            }
        }
    }

    pub fn string_at_va(&self, va: u64) -> Option<&StringEntry> {
        let analysis = self.analysis.as_ref()?;
        let &idx = analysis.string_by_va.get(&va)?;
        analysis.strings.get(idx)
    }

    pub fn estimate_stack_frame(&self, func_va: u64) -> (u64, Vec<StackSlotView>) {
        let Some(analysis) = &self.analysis else {
            return (0, Vec::new());
        };
        if let Some(func) = analysis.function_at(func_va)
            && (func.stack_frame.frame_size > 0 || !func.stack_frame.vars.is_empty())
        {
            let slots: Vec<StackSlotView> = func
                .stack_frame
                .vars
                .iter()
                .map(|v| StackSlotView {
                    offset: v.offset,
                    name: v.name.clone(),
                    ty: v.type_name.clone(),
                    size: v.size as usize,
                    is_saved_reg: v.is_saved_reg,
                })
                .collect();
            return (func.stack_frame.frame_size, slots);
        }
        let Some(insns) = analysis.disasm_by_func.get(&func_va) else {
            return (0, Vec::new());
        };
        let mut frame_size: u64 = 0;
        let mut slots: FxHashMap<i64, StackSlotView> = FxHashMap::default();
        for insn in insns.iter().take(64) {
            let m = insn.mnemonic.to_ascii_lowercase();
            let op = insn.operands.to_ascii_lowercase();
            if m == "sub" && (op.starts_with("sp, sp, #") || op.starts_with("rsp, ") || op.starts_with("esp, ")) {
                if let Some(imm) = parse_last_imm(&op)
                    && imm > 0
                    && imm <= 0x10000
                {
                    frame_size = frame_size.max(imm as u64);
                }
            } else if m == "stp" && op.contains("[sp") {
                if let Some(imm) = parse_bracket_disp(&op) {
                    if op.ends_with('!') && imm < 0 {
                        frame_size = frame_size.max((-imm) as u64);
                    }
                    let is_saved = op.contains("x29")
                        || op.contains("x30")
                        || op.contains("x19")
                        || op.contains("x20")
                        || op.contains("x21")
                        || op.contains("x22")
                        || op.contains("x23")
                        || op.contains("x24")
                        || op.contains("x25")
                        || op.contains("x26")
                        || op.contains("x27")
                        || op.contains("x28");
                    let name = if is_saved {
                        format!(
                            "saved_{}",
                            op.split(',').next().unwrap_or("reg").trim()
                        )
                    } else {
                        format!("var_{:X}", imm.unsigned_abs())
                    };
                    slots.entry(imm).or_insert(StackSlotView {
                        offset: imm,
                        name,
                        ty: "uint64_t[2]".to_string(),
                        size: 16,
                        is_saved_reg: is_saved,
                    });
                }
            } else if let Some(mo) = &insn.mem_operand {
                let is_stack = matches!(
                    mo.base.as_deref().map(|b| b.to_ascii_lowercase()).as_deref(),
                    Some("sp" | "rsp" | "esp" | "rbp" | "ebp" | "x29")
                );
                if is_stack && mo.disp != 0 {
                    let sz = (mo.size_bytes as usize).max(4);
                    let ty = match sz {
                        1 => "uint8_t",
                        2 => "uint16_t",
                        4 => "int32_t",
                        _ => "int64_t",
                    };
                    slots.entry(mo.disp).or_insert(StackSlotView {
                        offset: mo.disp,
                        name: if mo.disp < 0 {
                            format!("var_{:X}", (-mo.disp) as u64)
                        } else {
                            format!("arg_{:X}", mo.disp as u64)
                        },
                        ty: ty.to_string(),
                        size: sz,
                        is_saved_reg: false,
                    });
                }
            }
        }
        let mut out: Vec<StackSlotView> = slots.into_values().collect();
        out.sort_by_key(|s| s.offset);
        (frame_size, out)
    }

    pub fn rebuild_nav_band(&mut self) {
        self.nav_band_buckets.clear();
        let Some(analysis) = &self.analysis else {
            self.nav_band_min_va = 0;
            self.nav_band_max_va = 0;
            return;
        };

        let (min_va, max_va) = analysis.image.image_va_range();
        if min_va >= max_va {
            self.nav_band_min_va = 0;
            self.nav_band_max_va = 0;
            return;
        }
        self.nav_band_min_va = min_va;
        self.nav_band_max_va = max_va;

        const BUCKETS: usize = 240;
        let span = (max_va - min_va).max(1);
        let mut buckets = Vec::with_capacity(BUCKETS);
        let has_core_nav = !analysis.nav_band.is_empty();

        for i in 0..BUCKETS {
            let s_va = min_va + (span as u128 * i as u128 / BUCKETS as u128) as u64;
            let e_va = min_va + (span as u128 * (i + 1) as u128 / BUCKETS as u128) as u64;
            let mid = s_va + (e_va.saturating_sub(s_va)) / 2;
            let sec = analysis.image.section_at_va(mid);
            let sec_name = sec.map(|s| s.name.clone()).unwrap_or_default();

            let kind = if has_core_nav {
                use void_reverse::core::types::NavBandKind as CoreNav;
                let pos = analysis.nav_band.partition_point(|seg| seg.end_va <= s_va);
                if let Some(seg) = analysis.nav_band.get(pos)
                    && seg.start_va < e_va.max(s_va + 1)
                {
                    match seg.kind {
                        CoreNav::RegularFunc => NavBandKind::RegularFunc,
                        CoreNav::LibraryFunc => NavBandKind::ExportFunc,
                        CoreNav::Thunk => NavBandKind::Thunk,
                        CoreNav::StringData => NavBandKind::String,
                        CoreNav::ReadOnlyData | CoreNav::WritableData => NavBandKind::Data,
                        CoreNav::Unexplored => NavBandKind::Unexplored,
                    }
                } else {
                    NavBandKind::Unexplored
                }
            } else {
                let mut k = if let Some(s) = sec {
                    if s.executable {
                        NavBandKind::Unexplored
                    } else if s.name.contains("rodata") || s.name.contains("str") {
                        NavBandKind::String
                    } else {
                        NavBandKind::Data
                    }
                } else {
                    NavBandKind::Unexplored
                };
                let pos = analysis.functions.partition_point(|f| f.end_va <= s_va);
                if let Some(f) = analysis.functions.get(pos)
                    && f.va < e_va.max(s_va + 1)
                {
                    k = if f.is_import_stub {
                        NavBandKind::Thunk
                    } else if f.is_export {
                        NavBandKind::ExportFunc
                    } else {
                        NavBandKind::RegularFunc
                    };
                }
                k
            };

            buckets.push(NavBandBucket {
                start_va: s_va,
                end_va: e_va,
                kind,
                section: sec_name,
            });
        }
        self.nav_band_buckets = buckets;
    }

    pub fn recompute_sidebar_filter(&mut self) {
        self.filtered_func_indices.clear();
        self.filtered_export_indices.clear();
        self.filtered_import_indices.clear();
        self.filtered_string_indices.clear();
        self.filtered_name_entries.clear();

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
        let demangle = self.demangle_names;
        let renames = &self.annotations.renames;
        self.filtered_func_indices.sort_by(|&a, &b| {
            let fa = &analysis.functions[a];
            let fb = &analysis.functions[b];
            let ord = match sort_field {
                SortField::Va => fa.va.cmp(&fb.va),
                SortField::Size => fa.size.cmp(&fb.size),
                SortField::Xrefs => fa.callers.len().cmp(&fb.callers.len()),
                SortField::Name => {
                    let na = renames
                        .get(&fa.va)
                        .map(String::as_str)
                        .unwrap_or_else(|| fa.display_name(demangle));
                    let nb = renames
                        .get(&fb.va)
                        .map(String::as_str)
                        .unwrap_or_else(|| fb.display_name(demangle));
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
                        .or_else(|| demangle.then_some(sa.demangled.as_deref()).flatten())
                        .unwrap_or(&sa.name);
                    let nb = renames
                        .get(&sb.va)
                        .map(String::as_str)
                        .or_else(|| demangle.then_some(sb.demangled.as_deref()).flatten())
                        .unwrap_or(&sb.name);
                    na.to_ascii_lowercase().cmp(&nb.to_ascii_lowercase())
                }
            };
            if sort_asc { ord } else { ord.reverse() }
        });

        // Imports (regular IAT entries + delayed imports indexed at `imports.len()..`)
        let regular_imp_len = analysis.image.imports.len();
        for (i, s) in analysis
            .image
            .imports
            .iter()
            .chain(analysis.image.delayed_imports.iter())
            .enumerate()
        {
            if q.is_empty() {
                self.filtered_import_indices.push(i);
            } else {
                let disp = s.display_name(demangle).to_ascii_lowercase();
                let raw = s.name.to_ascii_lowercase();
                let lib = s.library.as_deref().unwrap_or("").to_ascii_lowercase();
                let va_hex = format!("{:x}", s.va);
                if disp.contains(&q)
                    || raw.contains(&q)
                    || lib.contains(&q)
                    || (!hex_q.is_empty() && va_hex.contains(hex_q))
                {
                    self.filtered_import_indices.push(i);
                }
            }
        }
        let import_at = |idx: usize| -> &SymbolInfo {
            if idx < regular_imp_len {
                &analysis.image.imports[idx]
            } else {
                &analysis.image.delayed_imports[idx - regular_imp_len]
            }
        };
        self.filtered_import_indices.sort_by(|&a, &b| {
            let sa = import_at(a);
            let sb = import_at(b);
            let ord = match sort_field {
                SortField::Va => sa.va.cmp(&sb.va),
                SortField::Size => sa.size.cmp(&sb.size),
                SortField::Xrefs => analysis
                    .xrefs_to
                    .get(&sa.va)
                    .map_or(0, Vec::len)
                    .cmp(&analysis.xrefs_to.get(&sb.va).map_or(0, Vec::len)),
                SortField::Name => sa
                    .display_name(demangle)
                    .to_ascii_lowercase()
                    .cmp(&sb.display_name(demangle).to_ascii_lowercase()),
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

        // Unified Names (IDA Names window: user renames + exports + named symbols + PLT stubs)
        let mut seen = FxHashSet::default();
        for (&va, name) in &self.annotations.renames {
            if q.is_empty()
                || name.to_ascii_lowercase().contains(&q)
                || format!("{va:x}").contains(hex_q)
            {
                seen.insert(va);
                self.filtered_name_entries.push(NameEntry {
                    va,
                    name: name.clone(),
                    tag: "USR",
                    is_custom: true,
                });
            }
        }
        for s in &analysis.image.exports {
            if s.va != 0 && seen.insert(s.va) {
                let name = self.display_symbol_name(s).to_string();
                if q.is_empty()
                    || name.to_ascii_lowercase().contains(&q)
                    || format!("{:x}", s.va).contains(hex_q)
                {
                    self.filtered_name_entries.push(NameEntry {
                        va: s.va,
                        name,
                        tag: "EXP",
                        is_custom: false,
                    });
                }
            }
        }
        for p in &analysis.image.plt_stubs {
            if p.stub_va != 0 && seen.insert(p.stub_va) {
                if q.is_empty()
                    || p.name.to_ascii_lowercase().contains(&q)
                    || format!("{:x}", p.stub_va).contains(hex_q)
                {
                    self.filtered_name_entries.push(NameEntry {
                        va: p.stub_va,
                        name: p.name.clone(),
                        tag: "PLT",
                        is_custom: false,
                    });
                }
            }
        }
        for f in &analysis.functions {
            if !f.name.starts_with("sub_") && seen.insert(f.va) {
                let disp = f.display_name(demangle);
                if q.is_empty()
                    || disp.to_ascii_lowercase().contains(&q)
                    || f.name.to_ascii_lowercase().contains(&q)
                    || format!("{:x}", f.va).contains(hex_q)
                {
                    self.filtered_name_entries.push(NameEntry {
                        va: f.va,
                        name: disp.to_string(),
                        tag: "SYM",
                        is_custom: false,
                    });
                }
            }
        }
        self.filtered_name_entries.sort_by(|a, b| {
            let ord = match sort_field {
                SortField::Va | SortField::Size | SortField::Xrefs => a.va.cmp(&b.va),
                SortField::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase()),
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

pub fn default_local_types() -> Vec<LocalTypeDef> {
    let presets = [
        "struct IMAGE_DOS_HEADER {\n    uint16_t e_magic;\n    uint16_t e_cblp;\n    uint16_t e_cp;\n    uint16_t e_crlc;\n    uint32_t e_lfanew;\n};",
        "struct Elf64_Ehdr {\n    uint8_t e_ident[16];\n    uint16_t e_type;\n    uint16_t e_machine;\n    uint32_t e_version;\n    uint64_t e_entry;\n    uint64_t e_phoff;\n    uint64_t e_shoff;\n    uint32_t e_flags;\n    uint16_t e_ehsize;\n    uint16_t e_phentsize;\n    uint16_t e_phnum;\n    uint16_t e_shentsize;\n    uint16_t e_shnum;\n};",
        "struct LIST_ENTRY {\n    void* Flink;\n    void* Blink;\n};",
        "struct UNICODE_STRING {\n    uint16_t Length;\n    uint16_t MaximumLength;\n    uint32_t _pad;\n    uint16_t* Buffer;\n};",
        "struct sockaddr_in {\n    uint16_t sin_family;\n    uint16_t sin_port;\n    uint32_t sin_addr;\n    uint8_t sin_zero[8];\n};",
        "struct timespec {\n    int64_t tv_sec;\n    int64_t tv_nsec;\n};",
    ];
    presets
        .iter()
        .filter_map(|src| {
            let mut def = parse_c_struct_def(src)?;
            def.builtin = true;
            Some(def)
        })
        .collect()
}

pub fn parse_c_struct_def(src: &str) -> Option<LocalTypeDef> {
    let trimmed = src.trim();
    let brace_open = trimmed.find('{')?;
    let brace_close = trimmed.rfind('}')?;
    if brace_close <= brace_open {
        return None;
    }
    let header = trimmed[..brace_open].trim();
    let body = &trimmed[brace_open + 1..brace_close];
    let mut header_parts = header.split_whitespace();
    let first = header_parts.next()?;
    let (kind, name) = if matches!(first, "struct" | "enum" | "union") {
        let n = header_parts.next().unwrap_or("unnamed_type");
        (first.to_string(), n.to_string())
    } else {
        ("struct".to_string(), first.to_string())
    };

    let mut fields = Vec::new();
    let mut offset = 0usize;
    let mut max_align = 1usize;

    for raw_stmt in body.split(';') {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() || stmt.starts_with("//") {
            continue;
        }
        // Strip trailing comment if any
        let stmt = stmt.split("//").next().unwrap_or("").trim();
        if stmt.is_empty() {
            continue;
        }
        // Parse `[type tokens...] name[count]`
        let tokens: Vec<&str> = stmt.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let mut last = tokens[tokens.len() - 1].to_string();
        let mut type_parts: Vec<String> = tokens[..tokens.len() - 1]
            .iter()
            .map(|s| s.to_string())
            .collect();
        while last.starts_with('*') {
            type_parts.push("*".to_string());
            last.remove(0);
        }
        let (field_name, array_len) = if let Some(lb) = last.find('[') {
            let rb = last[lb + 1..]
                .find(']')
                .map(|rel| lb + 1 + rel)
                .unwrap_or(last.len());
            let cnt = last[lb + 1..rb].trim().parse::<usize>().unwrap_or(1).max(1);
            (last[..lb].to_string(), cnt)
        } else {
            (last, 1)
        };
        let ty_str = if array_len > 1 {
            format!("{}[{}]", type_parts.join(" "), array_len)
        } else {
            type_parts.join(" ")
        };
        let (elem_size, elem_align) = c_type_size_align(&type_parts.join(" "));
        let align = elem_align.max(1);
        max_align = max_align.max(align);
        offset = (offset + align - 1) & !(align - 1);
        let field_size = elem_size * array_len;
        fields.push(LocalTypeField {
            name: field_name,
            ty: ty_str,
            offset,
            size: field_size,
        });
        offset += field_size;
    }

    let total_size = if offset == 0 {
        0
    } else {
        (offset + max_align - 1) & !(max_align - 1)
    };

    Some(LocalTypeDef {
        name,
        kind,
        size: total_size,
        align: max_align,
        fields,
        raw_c: trimmed.to_string(),
        builtin: false,
    })
}

fn c_type_size_align(ty: &str) -> (usize, usize) {
    let t = ty.trim();
    if t.contains('*') || t.contains("ptr") {
        return (8, 8);
    }
    match t {
        "char" | "int8_t" | "uint8_t" | "unsigned char" | "bool" | "BYTE" => (1, 1),
        "short" | "int16_t" | "uint16_t" | "unsigned short" | "WORD" | "wchar_t" => (2, 2),
        "int" | "int32_t" | "uint32_t" | "unsigned int" | "float" | "DWORD" | "LONG" | "ULONG" => {
            (4, 4)
        }
        "int64_t" | "uint64_t" | "long long" | "size_t" | "ssize_t" | "double" | "QWORD"
        | "uintptr_t" | "intptr_t" | "void*" | "__int64" => (8, 8),
        _ => (8, 8),
    }
}

fn parse_last_imm(s: &str) -> Option<i64> {
    let tok = s.split(',').last()?.trim().trim_start_matches('#');
    if let Some(hex) = tok.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(hex) = tok.strip_prefix("-0x") {
        i64::from_str_radix(hex, 16).ok().map(|v| -v)
    } else {
        tok.parse::<i64>().ok()
    }
}

fn parse_bracket_disp(s: &str) -> Option<i64> {
    let lb = s.find('[')?;
    let rb = s.find(']')?;
    let inner = &s[lb + 1..rb];
    parse_last_imm(inner)
}
