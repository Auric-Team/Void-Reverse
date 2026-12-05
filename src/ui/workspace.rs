use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::TryRecvError;
use gpui::{
    Context, InteractiveElement, IntoElement, KeyDownEvent, MouseButton, ParentElement, Render,
    ScrollStrategy, StatefulInteractiveElement, Styled, UniformListScrollHandle, Window, div, px,
    uniform_list,
};
use rustc_hash::FxHashMap;

use void_reverse::core::analyzer::{analyze_binary, scan_aob};
use void_reverse::core::loader::load_binary;
use void_reverse::core::project::{export_patched_binary, load_project, save_project};
use void_reverse::core::types::{
    AnalysisProgress, AnalysisResult, AnalysisStage, BytePatch, ProjectAnnotations, RelroLevel,
};
use void_reverse::decompiler::{decompile_function, export_all_to_c};
use crate::ui::decompile_view::render_decompile_view;
use crate::ui::disasm_view::render_disasm_view;
use crate::ui::graph_view::{center_graph_pan_x, compute_graph_layout, render_graph_view};
use crate::ui::hex_view::render_hex_view;
use crate::ui::inspector::render_inspector;
use crate::ui::modals::render_modal_overlay;
use crate::ui::sidebar::render_sidebar;
use crate::ui::state::{
    ActiveModal, BgEvent, BottomTab, DisasmRow, LaunchOptions, RecentBinary, SidebarTab, SortField,
    ViewMode, WorkspaceState,
};
use crate::ui::text_input::{TextInputOutcome, TextInputState};
use crate::ui::theme::{self, c, ca};

pub struct VoidWorkspace {
    pub state: WorkspaceState,
}

impl VoidWorkspace {
    pub fn new(launch: LaunchOptions, cx: &mut Context<Self>) -> Self {
        let mut recent_files = Vec::new();
        for candidate in [
            r"C:\Users\Abhi\Coding\projects\lib\libanogs.so",
            r"C:\Users\Abhi\Coding\projects\lib\libil2cpp.so",
            r"C:\Users\Abhi\Coding\projects\Void-Reverse\tools\fxc_shim.exe",
        ] {
            let p = Path::new(candidate);
            if p.exists() {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(candidate)
                    .to_string();
                let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                recent_files.push(RecentBinary {
                    path: candidate.to_string(),
                    name,
                    summary: format_bytes(sz),
                });
            }
        }

        let state = WorkspaceState {
            analysis: None,
            annotations: ProjectAnnotations::default(),
            project_path: None,
            dirty_project: false,
            is_analyzing: false,
            progress: None,
            bg_rx: None,
            status_banner: None,
            export_progress: None,
            view_mode: ViewMode::Overview,
            current_va: 0,
            selected_func_va: None,
            nav_back: Vec::new(),
            nav_forward: Vec::new(),
            show_sidebar: true,
            show_inspector: true,
            show_bottom: false,
            show_bytes_in_disasm: true,
            sidebar_tab: SidebarTab::Functions,
            sort_field: SortField::Va,
            sort_asc: true,
            sidebar_filter: TextInputState::new("Filter name, VA, string...", true, cx.focus_handle()),
            filtered_func_indices: Vec::new(),
            filtered_export_indices: Vec::new(),
            filtered_import_indices: Vec::new(),
            filtered_string_indices: Vec::new(),
            sidebar_scroll: UniformListScrollHandle::default(),
            disasm_rows: Vec::new(),
            disasm_scroll: UniformListScrollHandle::default(),
            decompile_cache: FxHashMap::default(),
            active_decompiled: None,
            decompile_scroll: UniformListScrollHandle::default(),
            highlighted_decompile_line: None,
            graph_layout: None,
            graph_pan_x: 20.0,
            graph_pan_y: 20.0,
            graph_zoom: 1.0,
            graph_dragging: false,
            graph_drag_last: None,
            graph_selected_block: None,
            hex_scroll: UniformListScrollHandle::default(),
            hex_selected_offset: None,
            bottom_tab: BottomTab::AobSearch,
            aob_input: TextInputState::new("AOB pattern e.g. FD 7B ?? A9", true, cx.focus_handle()),
            aob_matches: Vec::new(),
            aob_scanning: false,
            bottom_scroll: UniformListScrollHandle::default(),
            modal: ActiveModal::None,
            modal_input: TextInputState::new("", true, cx.focus_handle()),
            recent_files,
            root_focus: cx.focus_handle(),
            pending_launch: Some(launch.clone()),
        };

        let mut ws = Self { state };
        if let Some(v) = launch.view {
            ws.state.view_mode = v;
        }
        if let Some(t) = launch.tab {
            ws.state.sidebar_tab = t;
        }
        if let Some(d) = launch.drawer {
            ws.state.show_bottom = true;
            ws.state.bottom_tab = d;
        }
        if let Some(m) = launch.modal {
            ws.state.modal = m;
        }
        if let Some(path) = launch.binary_path {
            ws.start_loading_binary(path, cx);
        }
        ws
    }

    pub fn set_status(&mut self, msg: impl Into<String>, is_err: bool, cx: &mut Context<Self>) {
        self.state.status_banner = Some((msg.into(), is_err));
        cx.notify();
    }

    pub fn open_binary_dialog(&mut self, cx: &mut Context<Self>) {
        let picked = rfd::FileDialog::new()
            .set_title("Open Binary (ELF / PE / Mach-O)")
            .add_filter("Binaries", &["so", "exe", "dll", "sys", "dylib", "bin", "o"])
            .add_filter("All Files", &["*"])
            .pick_file();
        if let Some(path) = picked {
            self.start_loading_binary(path.to_string_lossy().into_owned(), cx);
        }
    }

    pub fn start_loading_binary(&mut self, path: String, cx: &mut Context<Self>) {
        if self.state.is_analyzing {
            return;
        }
        self.state.is_analyzing = true;
        self.state.progress = Some(AnalysisProgress {
            stage: AnalysisStage::Loading,
            percent: 0.02,
            message: format!("Loading {path}..."),
            functions_found: 0,
            strings_found: 0,
            xrefs_found: 0,
        });
        self.state.status_banner = None;
        self.state.decompile_cache.clear();
        self.state.active_decompiled = None;
        self.state.aob_matches.clear();

        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.state.bg_rx = Some(rx);

        let path_clone = path.clone();
        std::thread::spawn(move || {
            let (ptx, prx) = crossbeam_channel::unbounded::<AnalysisProgress>();
            let tx_prog = tx.clone();
            let forwarder = std::thread::spawn(move || {
                while let Ok(p) = prx.recv() {
                    let _ = tx_prog.send(BgEvent::AnalysisProgress(p));
                }
            });

            let res = load_binary(Path::new(&path_clone))
                .map(Arc::new)
                .and_then(|img| analyze_binary(img, Some(&ptx)).map(Arc::new));
            drop(ptx);
            let _ = forwarder.join();

            let _ = tx.send(BgEvent::AnalysisFinished(
                res.map_err(|e| format!("{e:#}")),
            ));
        });

        self.spawn_bg_poller(cx);
        cx.notify();
    }

    fn spawn_bg_poller(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(25))
                    .await;

                let keep_polling = this
                    .update(cx, |ws, cx| ws.poll_bg_events(cx))
                    .unwrap_or(false);
                if !keep_polling {
                    break;
                }
            }
        })
        .detach();
    }

    fn poll_bg_events(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(rx) = self.state.bg_rx.clone() else {
            return false;
        };

        let mut changed = false;
        let mut finished = false;

        loop {
            match rx.try_recv() {
                Ok(BgEvent::AnalysisProgress(p)) => {
                    self.state.progress = Some(p);
                    changed = true;
                }
                Ok(BgEvent::AnalysisFinished(res)) => {
                    self.state.is_analyzing = false;
                    self.state.progress = None;
                    self.state.bg_rx = None;
                    changed = true;
                    match res {
                        Ok(analysis) => self.on_analysis_ready(analysis, cx),
                        Err(err) => self.set_status(format!("Analysis failed: {err}"), true, cx),
                    }
                    // If on_analysis_ready started a follow-up task (e.g. CLI --aob), keep polling!
                    finished = self.state.bg_rx.is_none();
                    break;
                }
                Ok(BgEvent::AobFinished(res)) => {
                    self.state.aob_scanning = false;
                    finished = true;
                    changed = true;
                    match res {
                        Ok(matches) => {
                            let cnt = matches.len();
                            self.state.aob_matches = matches;
                            self.state.show_bottom = true;
                            self.state.bottom_tab = BottomTab::AobSearch;
                            self.set_status(format!("AOB scan: {cnt} matches"), false, cx);
                        }
                        Err(e) => self.set_status(format!("AOB error: {e}"), true, cx),
                    }
                }
                Ok(BgEvent::ExportFinished(res)) => {
                    self.state.export_progress = None;
                    finished = true;
                    changed = true;
                    match res {
                        Ok((out, funcs, ms)) => {
                            self.set_status(
                                format!("Exported {funcs} functions to {out} in {ms} ms"),
                                false,
                                cx,
                            );
                        }
                        Err(e) => self.set_status(format!("Export failed: {e}"), true, cx),
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    finished = true;
                    break;
                }
            }
        }

        if finished {
            self.state.bg_rx = None;
        }
        if changed {
            cx.notify();
        }
        !finished
    }

    fn on_analysis_ready(&mut self, analysis: Arc<AnalysisResult>, cx: &mut Context<Self>) {
        let bin_path = analysis.image.path.clone();
        self.state.annotations = ProjectAnnotations {
            binary_path: bin_path.clone(),
            ..Default::default()
        };

        // Auto-load sidecar .voidproj if present
        let sidecar = PathBuf::from(format!("{bin_path}.voidproj"));
        if sidecar.exists()
            && let Ok(proj) = load_project(&sidecar)
        {
            self.state.annotations = proj;
            self.state.project_path = Some(sidecar.to_string_lossy().into_owned());
        }

        let initial_va = analysis
            .functions
            .iter()
            .find(|f| f.is_export)
            .or_else(|| analysis.function_at(analysis.image.entry_point))
            .or_else(|| analysis.functions.first())
            .map(|f| f.va)
            .unwrap_or(analysis.image.entry_point);

        let fn_cnt = analysis.functions.len();
        let str_cnt = analysis.strings.len();
        let ms = analysis.analysis_time_ms;

        self.state.analysis = Some(analysis);
        self.state.nav_back.clear();
        self.state.nav_forward.clear();
        self.state.selected_func_va = None;
        self.state.recompute_sidebar_filter();

        let pending = self.state.pending_launch.take();
        let target_va = pending
            .as_ref()
            .and_then(|p| p.func.as_deref())
            .and_then(|q| self.resolve_goto_query(q))
            .unwrap_or(initial_va);

        self.state.view_mode = pending
            .as_ref()
            .and_then(|p| p.view)
            .unwrap_or(ViewMode::Split);

        if target_va != 0 {
            self.jump_to_va(target_va, false, cx);
        }

        if let Some(p) = pending {
            if let Some(t) = p.tab {
                self.state.sidebar_tab = t;
            }
            if let Some(d) = p.drawer {
                self.state.show_bottom = true;
                self.state.bottom_tab = d;
            }
            if let Some(m) = p.modal {
                self.state.modal = m;
            }
            if let Some(pat) = p.aob {
                self.state.aob_input.set_value(pat.clone());
                self.start_aob_scan(pat, cx);
            }
        }

        self.set_status(
            format!("Analyzed {fn_cnt} functions, {str_cnt} strings in {ms} ms"),
            false,
            cx,
        );
    }

    pub fn jump_to_va(&mut self, va: u64, push_history: bool, cx: &mut Context<Self>) {
        if push_history && self.state.current_va != 0 && self.state.current_va != va {
            self.state.nav_back.push(self.state.current_va);
            self.state.nav_forward.clear();
        }
        self.state.current_va = va;

        let Some(analysis) = self.state.analysis.clone() else {
            return;
        };

        if let Some(off) = analysis.image.va_to_offset(va) {
            self.state.hex_selected_offset = Some(off);
            self.state
                .hex_scroll
                .scroll_to_item(off / 16, ScrollStrategy::Top);
        }

        let target_func_va = analysis.function_at(va).map(|f| f.va);
        if let Some(fva) = target_func_va {
            if self.state.selected_func_va != Some(fva) {
                self.state.selected_func_va = Some(fva);
                self.state.build_disasm_rows_for_func(fva);
                self.ensure_decompiled(fva);
                if let Some(cfg) = analysis.cfgs.get(&fva) {
                    let gl = compute_graph_layout(cfg);
                    let fit = (880.0 / gl.total_width)
                        .min(620.0 / gl.total_height)
                        .clamp(0.45, 1.0);
                    self.state.graph_pan_x = center_graph_pan_x(&gl, fit, 880.0);
                    self.state.graph_pan_y = 20.0;
                    self.state.graph_zoom = fit;
                    self.state.graph_layout = Some(gl);
                    self.state.graph_selected_block = Some(0);
                } else {
                    self.state.graph_layout = None;
                }
            }
            if let Some(row_idx) = self.state.disasm_rows.iter().position(|r| match r {
                DisasmRow::Insn { va: rva, .. } => *rva == va,
                DisasmRow::FuncHeader { va: hva, .. } => *hva == va,
            }) {
                self.state
                    .disasm_scroll
                    .scroll_to_item(row_idx, ScrollStrategy::Center);
            }
            if let Some(df) = &self.state.active_decompiled
                && let Some(&line_idx) = df.va_to_line.get(&va)
            {
                self.state.highlighted_decompile_line = Some(line_idx);
                self.state
                    .decompile_scroll
                    .scroll_to_item(line_idx, ScrollStrategy::Center);
            }
        } else {
            // Data / string VA: jump to Hex if currently in Graph, otherwise keep current view
            if matches!(self.state.view_mode, ViewMode::Graph) {
                self.state.view_mode = ViewMode::Hex;
            }
        }
        cx.notify();
    }

    pub fn select_disasm_va(&mut self, va: u64, cx: &mut Context<Self>) {
        self.state.current_va = va;
        if let Some(analysis) = &self.state.analysis
            && let Some(off) = analysis.image.va_to_offset(va)
        {
            self.state.hex_selected_offset = Some(off);
        }
        if let Some(df) = &self.state.active_decompiled
            && let Some(&line_idx) = df.va_to_line.get(&va)
        {
            self.state.highlighted_decompile_line = Some(line_idx);
            self.state
                .decompile_scroll
                .scroll_to_item(line_idx, ScrollStrategy::Center);
        }
        cx.notify();
    }

    pub fn sync_disasm_to_va(&mut self, va: u64, cx: &mut Context<Self>) {
        self.state.current_va = va;
        if let Some(row_idx) = self.state.disasm_rows.iter().position(|r| match r {
            DisasmRow::Insn { va: rva, .. } => *rva == va,
            _ => false,
        }) {
            self.state
                .disasm_scroll
                .scroll_to_item(row_idx, ScrollStrategy::Center);
        }
        cx.notify();
    }

    fn ensure_decompiled(&mut self, func_va: u64) {
        if let Some(cached) = self.state.decompile_cache.get(&func_va) {
            self.state.active_decompiled = Some(cached.clone());
            return;
        }
        if let Some(analysis) = &self.state.analysis {
            let df = decompile_function(analysis, func_va, &self.state.annotations);
            self.state.decompile_cache.insert(func_va, df.clone());
            self.state.active_decompiled = Some(df);
        }
    }

    pub fn nav_back(&mut self, cx: &mut Context<Self>) {
        if let Some(prev) = self.state.nav_back.pop() {
            let cur = self.state.current_va;
            if cur != 0 {
                self.state.nav_forward.push(cur);
            }
            self.jump_to_va(prev, false, cx);
        }
    }

    pub fn nav_forward(&mut self, cx: &mut Context<Self>) {
        if let Some(next) = self.state.nav_forward.pop() {
            let cur = self.state.current_va;
            if cur != 0 {
                self.state.nav_back.push(cur);
            }
            self.jump_to_va(next, false, cx);
        }
    }

    pub fn toggle_bookmark(&mut self, va: u64, cx: &mut Context<Self>) {
        if va == 0 {
            return;
        }
        if let Some(pos) = self.state.annotations.bookmarks.iter().position(|&b| b == va) {
            self.state.annotations.bookmarks.remove(pos);
            self.set_status(format!("Removed bookmark @ 0x{va:08x}"), false, cx);
        } else {
            self.state.annotations.bookmarks.push(va);
            self.set_status(format!("Bookmarked 0x{va:08x}"), false, cx);
        }
        self.state.dirty_project = true;
        cx.notify();
    }

    pub fn start_aob_scan(&mut self, pattern: String, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        if self.state.aob_scanning || self.state.is_analyzing {
            return;
        }
        self.state.aob_scanning = true;
        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.state.bg_rx = Some(rx);
        std::thread::spawn(move || {
            let res = scan_aob(&analysis.image, Some(&analysis), &pattern)
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(BgEvent::AobFinished(res));
        });
        self.spawn_bg_poller(cx);
        cx.notify();
    }

    pub fn export_all_c(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.c", analysis.image.file_name);
        let picked = rfd::FileDialog::new()
            .set_title("Export Full Hex-Rays Pseudo-C")
            .set_file_name(&default_name)
            .add_filter("C Source", &["c"])
            .save_file();
        let Some(out_path) = picked else {
            return;
        };

        let annotations = self.state.annotations.clone();
        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.state.bg_rx = Some(rx);
        self.state.export_progress = Some((0.0, "Exporting C...".to_string()));

        std::thread::spawn(move || {
            let start = Instant::now();
            let res = export_all_to_c(&analysis, &annotations, &out_path, |_pct, _msg| {})
                .map(|stats| {
                    (
                        out_path.to_string_lossy().into_owned(),
                        stats.functions_exported,
                        start.elapsed().as_millis() as u64,
                    )
                })
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(BgEvent::ExportFinished(res));
        });
        self.spawn_bg_poller(cx);
        cx.notify();
    }

    pub fn save_project_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = &self.state.analysis else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.voidproj", analysis.image.file_name);
        let target = if let Some(p) = &self.state.project_path {
            PathBuf::from(p)
        } else {
            let Some(p) = rfd::FileDialog::new()
                .set_title("Save Void-Reverse Project")
                .set_file_name(&default_name)
                .add_filter("Void Project", &["voidproj"])
                .save_file()
            else {
                return;
            };
            p
        };
        match save_project(&target, &self.state.annotations) {
            Ok(()) => {
                self.state.project_path = Some(target.to_string_lossy().into_owned());
                self.state.dirty_project = false;
                self.set_status(format!("Saved {}", target.display()), false, cx);
            }
            Err(e) => self.set_status(format!("Save failed: {e}"), true, cx),
        }
    }

    pub fn load_project_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(picked) = rfd::FileDialog::new()
            .set_title("Load Void-Reverse Project")
            .add_filter("Void Project", &["voidproj"])
            .pick_file()
        else {
            return;
        };
        match load_project(&picked) {
            Ok(proj) => {
                self.state.annotations = proj;
                self.state.project_path = Some(picked.to_string_lossy().into_owned());
                self.state.dirty_project = false;
                self.state.decompile_cache.clear();
                self.state.recompute_sidebar_filter();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
                self.set_status(format!("Loaded {}", picked.display()), false, cx);
            }
            Err(e) => self.set_status(format!("Load failed: {e}"), true, cx),
        }
    }

    pub fn export_patched_binary(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = &self.state.analysis else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        if self.state.annotations.patches.is_empty() {
            self.set_status("No byte patches recorded", true, cx);
            return;
        }
        let default_name = format!("{}.patched", analysis.image.file_name);
        let Some(out_path) = rfd::FileDialog::new()
            .set_title("Export Patched Binary")
            .set_file_name(&default_name)
            .save_file()
        else {
            return;
        };
        match export_patched_binary(&analysis.image, &self.state.annotations.patches, &out_path) {
            Ok(cnt) => self.set_status(
                format!("Wrote {cnt} patches to {}", out_path.display()),
                false,
                cx,
            ),
            Err(e) => self.set_status(format!("Patch export failed: {e}"), true, cx),
        }
    }

    pub fn open_modal(&mut self, modal: ActiveModal, window: &mut Window, cx: &mut Context<Self>) {
        let prefill = match &modal {
            ActiveModal::Rename(va) => self
                .state
                .annotations
                .renames
                .get(va)
                .cloned()
                .or_else(|| self.state.resolve_name_at_va(*va))
                .unwrap_or_default(),
            ActiveModal::Comment(va) => self
                .state
                .annotations
                .comments
                .get(va)
                .cloned()
                .unwrap_or_default(),
            ActiveModal::AobScan => self.state.aob_input.value.clone(),
            _ => String::new(),
        };
        self.state.modal = modal;
        self.state.modal_input.set_value(prefill);
        self.state.modal_input.focus.focus(window);
        cx.notify();
    }

    pub fn close_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.modal = ActiveModal::None;
        self.state.root_focus.focus(window);
        cx.notify();
    }

    pub fn submit_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let val = self.state.modal_input.value.trim().to_string();
        let modal = self.state.modal.clone();
        self.state.modal = ActiveModal::None;
        self.state.root_focus.focus(window);

        match modal {
            ActiveModal::GoTo => {
                if let Some(va) = self.resolve_goto_query(&val) {
                    self.jump_to_va(va, true, cx);
                } else {
                    self.set_status(format!("Target not found: {val}"), true, cx);
                }
            }
            ActiveModal::Rename(va) => {
                if val.is_empty() {
                    self.state.annotations.renames.remove(&va);
                } else {
                    self.state.annotations.renames.insert(va, val);
                }
                self.state.dirty_project = true;
                self.state.decompile_cache.remove(&va);
                self.state.recompute_sidebar_filter();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
            }
            ActiveModal::Comment(va) => {
                if val.is_empty() {
                    self.state.annotations.comments.remove(&va);
                } else {
                    self.state.annotations.comments.insert(va, val);
                }
                self.state.dirty_project = true;
                if let Some(fva) = self.state.selected_func_va {
                    self.state.decompile_cache.remove(&fva);
                    self.ensure_decompiled(fva);
                }
            }
            ActiveModal::AobScan => {
                if !val.is_empty() {
                    self.state.aob_input.set_value(val.clone());
                    self.start_aob_scan(val, cx);
                }
            }
            ActiveModal::PatchBytes(va) => {
                let mut bytes = Vec::new();
                let mut valid = !val.is_empty();
                for tok in val.split_whitespace() {
                    if let Ok(b) = u8::from_str_radix(tok, 16) {
                        bytes.push(b);
                    } else {
                        valid = false;
                        break;
                    }
                }
                if valid {
                    if let Some(analysis) = &self.state.analysis {
                        let orig = analysis
                            .image
                            .read_bytes(va, bytes.len())
                            .map(|s| s.to_vec())
                            .unwrap_or_else(|| vec![0; bytes.len()]);
                        self.state.annotations.patches.push(BytePatch {
                            va,
                            original: orig,
                            patched: bytes,
                            note: None,
                        });
                        self.state.dirty_project = true;
                        self.state.show_bottom = true;
                        self.state.bottom_tab = BottomTab::Patches;
                        self.set_status(format!("Patched bytes @ 0x{va:08x}"), false, cx);
                    }
                } else {
                    self.set_status("Invalid hex byte sequence", true, cx);
                }
            }
            ActiveModal::CommandPalette | ActiveModal::None => {}
        }
        cx.notify();
    }

    fn resolve_goto_query(&self, q: &str) -> Option<u64> {
        let trimmed = q.trim();
        if trimmed.is_empty() {
            return None;
        }
        let hex_str = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if hex_str.chars().all(|c| c.is_ascii_hexdigit())
            && let Ok(va) = u64::from_str_radix(hex_str, 16)
        {
            return Some(va);
        }
        let analysis = self.state.analysis.as_ref()?;
        let ql = trimmed.to_ascii_lowercase();
        for (&va, name) in &self.state.annotations.renames {
            if name.to_ascii_lowercase() == ql {
                return Some(va);
            }
        }
        if let Some(f) = analysis
            .functions
            .iter()
            .find(|f| f.name.to_ascii_lowercase() == ql)
        {
            return Some(f.va);
        }
        if let Some(s) = analysis
            .image
            .exports
            .iter()
            .find(|s| s.name.to_ascii_lowercase().contains(&ql))
        {
            return Some(s.va);
        }
        analysis
            .functions
            .iter()
            .find(|f| f.name.to_ascii_lowercase().contains(&ql))
            .map(|f| f.va)
    }

    fn handle_key_down(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        // 1. Route to active modal input
        if !matches!(self.state.modal, ActiveModal::None) {
            if matches!(self.state.modal, ActiveModal::CommandPalette) {
                if ev.keystroke.key == "escape" {
                    self.close_modal(window, cx);
                }
                return;
            }
            match self.state.modal_input.handle_key_down(ev, cx) {
                TextInputOutcome::Submit => self.submit_modal(window, cx),
                TextInputOutcome::Cancel => self.close_modal(window, cx),
                TextInputOutcome::Changed | TextInputOutcome::Ignored => cx.notify(),
            }
            return;
        }

        // 2. Route to focused sidebar filter or AOB input (allow Ctrl+O/S/E/K global shortcuts)
        let is_global_ctrl = ev.keystroke.modifiers.control
            && matches!(
                ev.keystroke.key.as_str(),
                "o" | "O" | "s" | "S" | "e" | "E" | "k" | "K"
            );
        if !is_global_ctrl && self.state.sidebar_filter.focus.is_focused(window) {
            match self.state.sidebar_filter.handle_key_down(ev, cx) {
                TextInputOutcome::Changed => {
                    self.state.recompute_sidebar_filter();
                    cx.notify();
                }
                TextInputOutcome::Cancel => {
                    self.state.root_focus.focus(window);
                    cx.notify();
                }
                TextInputOutcome::Submit | TextInputOutcome::Ignored => cx.notify(),
            }
            return;
        }

        if !is_global_ctrl && self.state.aob_input.focus.is_focused(window) {
            match self.state.aob_input.handle_key_down(ev, cx) {
                TextInputOutcome::Submit => {
                    let pat = self.state.aob_input.value.clone();
                    if !pat.trim().is_empty() {
                        self.start_aob_scan(pat, cx);
                    }
                }
                TextInputOutcome::Cancel => {
                    self.state.root_focus.focus(window);
                    cx.notify();
                }
                TextInputOutcome::Changed | TextInputOutcome::Ignored => cx.notify(),
            }
            return;
        }

        // 3. Global IDE hotkeys
        let ks = &ev.keystroke;
        let key = ks.key.as_str();

        if ks.modifiers.control {
            match key {
                "o" | "O" => self.open_binary_dialog(cx),
                "s" | "S" => self.save_project_dialog(cx),
                "e" | "E" => self.export_all_c(cx),
                "k" | "K" => self.open_modal(ActiveModal::CommandPalette, window, cx),
                "f" | "F" => {
                    if ks.modifiers.shift {
                        self.open_modal(ActiveModal::AobScan, window, cx);
                    } else {
                        self.state.show_sidebar = true;
                        self.state.sidebar_filter.focus.focus(window);
                        cx.notify();
                    }
                }
                _ => {}
            }
            return;
        }

        if ks.modifiers.alt {
            match key {
                "left" => self.nav_back(cx),
                "right" => self.nav_forward(cx),
                _ => {}
            }
            return;
        }

        match key {
            "g" | "G" => self.open_modal(ActiveModal::GoTo, window, cx),
            "n" | "N" => {
                let target = self.state.selected_func_va.unwrap_or(self.state.current_va);
                if target != 0 {
                    self.open_modal(ActiveModal::Rename(target), window, cx);
                }
            }
            ";" => {
                if self.state.current_va != 0 {
                    self.open_modal(ActiveModal::Comment(self.state.current_va), window, cx);
                }
            }
            "b" | "B" => self.toggle_bookmark(self.state.current_va, cx),
            "p" | "P" => {
                if self.state.current_va != 0 {
                    self.open_modal(ActiveModal::PatchBytes(self.state.current_va), window, cx);
                }
            }
            "x" | "X" => {
                self.state.show_inspector = !self.state.show_inspector;
                cx.notify();
            }
            "space" => {
                self.state.view_mode = match self.state.view_mode {
                    ViewMode::Split => ViewMode::Graph,
                    ViewMode::Graph => ViewMode::Disasm,
                    ViewMode::Disasm => ViewMode::Decompile,
                    _ => ViewMode::Split,
                };
                cx.notify();
            }
            "escape" => self.nav_back(cx),
            _ => {}
        }
    }
}

impl Render for VoidWorkspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div()
            .id("void-root")
            .track_focus(&self.state.root_focus)
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .flex()
            .flex_col()
            .bg(c(theme::BG_BASE))
            .text_color(c(theme::TEXT_PRIMARY))
            .font_family(theme::FONT_UI)
            .on_key_down(cx.listener(|this, ev, window, cx| {
                this.handle_key_down(ev, window, cx);
            }))
            .child(self.render_top_bar(cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .when(self.state.show_sidebar, |d| {
                        d.child(render_sidebar(self, window, cx))
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .flex()
                            .flex_col()
                            .child(self.render_center_workspace(window, cx))
                            .when(self.state.show_bottom, |d| {
                                d.child(self.render_bottom_drawer(window, cx))
                            }),
                    )
                    .when(self.state.show_inspector, |d| {
                        d.child(render_inspector(self, window, cx))
                    }),
            )
            .child(self.render_status_bar(cx));

        if let Some(modal) = render_modal_overlay(self, window, cx) {
            root = root.child(modal);
        }

        div()
            .id("void-shell")
            .size_full()
            .flex()
            .flex_col()
            .bg(c(theme::BG_BASE))
            .child(crate::ui::titlebar::render_titlebar(self, window))
            .child(root)
    }
}

impl VoidWorkspace {
    fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pill = if let Some(a) = &self.state.analysis {
            format!(
                "{} | {} | {} | {} fns",
                a.image.file_name,
                a.image.format.display_name(),
                a.image.arch.display_name(),
                a.functions.len(),
            )
        } else {
            "No binary loaded".to_string()
        };

        div()
            .h(px(36.0))
            .w_full()
            .px(px(8.0))
            .bg(c(theme::BG_SURFACE))
            .border_b_1()
            .border_color(c(theme::BORDER))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(6.0))
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .min_w_0()
                    .flex_1()
                    .child(top_btn(
                        "top-open",
                        "Open",
                        false,
                        cx.listener(|this, _ev, _w, cx| this.open_binary_dialog(cx)),
                    ))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .max_w(px(480.0))
                            .overflow_x_hidden()
                            .whitespace_nowrap()
                            .px(px(7.0))
                            .py(px(3.0))
                            .rounded(px(3.0))
                            .bg(c(theme::BG_PANEL))
                            .border_1()
                            .border_color(c(theme::BORDER))
                            .font_family(theme::FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(theme::TEXT_SECONDARY))
                            .child(pill),
                    ),
            )
            // View mode switcher
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(2.0))
                    .p(px(2.0))
                    .rounded(px(4.0))
                    .bg(c(theme::BG_BASE))
                    .border_1()
                    .border_color(c(theme::BORDER))
                    .children(ViewMode::ALL.iter().enumerate().map(|(i, &vm)| {
                        let active = self.state.view_mode == vm;
                        div()
                            .id(("vm-btn", i))
                            .px(px(7.0))
                            .py(px(3.0))
                            .rounded(px(3.0))
                            .bg(if active {
                                c(theme::ACCENT_DIM)
                            } else {
                                ca(theme::BG_BASE, 0)
                            })
                            .text_size(px(11.0))
                            .text_color(if active {
                                c(theme::ACCENT)
                            } else {
                                c(theme::TEXT_SECONDARY)
                            })
                            .cursor_pointer()
                            .hover(|s| s.bg(c(theme::BG_HOVER)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev, _w, cx| {
                                    this.state.view_mode = vm;
                                    cx.notify();
                                }),
                            )
                            .child(vm.label())
                    })),
            )
            // Right quick actions
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(3.0))
                    .child(top_btn(
                        "top-goto",
                        "GoTo",
                        false,
                        cx.listener(|this, _ev, w, cx| this.open_modal(ActiveModal::GoTo, w, cx)),
                    ))
                    .child(top_btn(
                        "top-aob",
                        "AOB",
                        false,
                        cx.listener(|this, _ev, w, cx| {
                            this.open_modal(ActiveModal::AobScan, w, cx)
                        }),
                    ))
                    .child(top_btn(
                        "top-export",
                        "Export .c",
                        false,
                        cx.listener(|this, _ev, _w, cx| this.export_all_c(cx)),
                    ))
                    .child(top_btn(
                        "top-save",
                        if self.state.dirty_project { "Save*" } else { "Save" },
                        self.state.dirty_project,
                        cx.listener(|this, _ev, _w, cx| this.save_project_dialog(cx)),
                    ))
                    .child(top_btn(
                        "top-sb",
                        "Nav",
                        self.state.show_sidebar,
                        cx.listener(|this, _ev, _w, cx| {
                            this.state.show_sidebar = !this.state.show_sidebar;
                            cx.notify();
                        }),
                    ))
                    .child(top_btn(
                        "top-insp",
                        "Insp",
                        self.state.show_inspector,
                        cx.listener(|this, _ev, _w, cx| {
                            this.state.show_inspector = !this.state.show_inspector;
                            cx.notify();
                        }),
                    ))
                    .child(top_btn(
                        "top-bot",
                        "Drawer",
                        self.state.show_bottom,
                        cx.listener(|this, _ev, _w, cx| {
                            this.state.show_bottom = !this.state.show_bottom;
                            cx.notify();
                        }),
                    )),
            )
    }

    fn render_center_workspace(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        if self.state.is_analyzing {
            let p = self.state.progress.clone();
            let pct = p.as_ref().map(|x| x.percent.clamp(0.0, 1.0)).unwrap_or(0.05);
            let msg = p
                .as_ref()
                .map(|x| x.message.clone())
                .unwrap_or_else(|| "Analyzing...".to_string());
            let stats = p
                .as_ref()
                .map(|x| {
                    format!(
                        "Functions: {}   Strings: {}   XREFs: {}",
                        x.functions_found, x.strings_found, x.xrefs_found
                    )
                })
                .unwrap_or_default();

            return div()
                .flex_1()
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(c(theme::BG_BASE))
                .child(
                    div()
                        .w(px(440.0))
                        .p(px(20.0))
                        .bg(c(theme::BG_PANEL))
                        .border_1()
                        .border_color(c(theme::BORDER))
                        .rounded(px(5.0))
                        .flex()
                        .flex_col()
                        .gap(px(10.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(12.0))
                                        .text_color(c(theme::ACCENT))
                                        .child("MULTI-THREADED ANALYSIS"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.5))
                                        .text_color(c(theme::TEXT_PRIMARY))
                                        .child(format!("{:.0}%", pct * 100.0)),
                                ),
                        )
                        .child(
                            div()
                                .w_full()
                                .h(px(6.0))
                                .rounded(px(3.0))
                                .bg(c(theme::BG_BASE))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .h_full()
                                        .w(px(400.0 * pct))
                                        .bg(c(theme::ACCENT)),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(c(theme::TEXT_SECONDARY))
                                .child(msg),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_MUTED))
                                .child(stats),
                        ),
                )
                .into_any_element();
        }

        match self.state.view_mode {
            ViewMode::Overview => self.render_overview(cx).into_any_element(),
            ViewMode::Split => div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .border_r_1()
                        .border_color(c(theme::BORDER))
                        .flex()
                        .child(render_disasm_view(self, window, cx)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .flex()
                        .child(render_decompile_view(self, window, cx)),
                )
                .into_any_element(),
            ViewMode::Disasm => render_disasm_view(self, window, cx).into_any_element(),
            ViewMode::Decompile => render_decompile_view(self, window, cx).into_any_element(),
            ViewMode::Graph => render_graph_view(self, window, cx).into_any_element(),
            ViewMode::Hex => render_hex_view(self, window, cx).into_any_element(),
        }
    }

    fn render_overview(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(analysis) = &self.state.analysis else {
            return div()
                .id("overview-empty")
                .flex_1()
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(c(theme::BG_BASE))
                .child(
                    div()
                        .w(px(520.0))
                        .p(px(24.0))
                        .bg(c(theme::BG_PANEL))
                        .border_1()
                        .border_color(c(theme::BORDER))
                        .rounded(px(6.0))
                        .flex()
                        .flex_col()
                        .gap(px(14.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(16.0))
                                        .text_color(c(theme::ACCENT))
                                        .child("VOID-REVERSE"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.0))
                                        .text_color(c(theme::TEXT_MUTED))
                                        .child("ELF / PE / Mach-O Workstation"),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(c(theme::TEXT_SECONDARY))
                                .child("Multi-threaded disassembly, CFG graph, XREFs, AOB scanning, and Hex-Rays-style Pseudo-C decompilation."),
                        )
                        .child(
                            div()
                                .id("ov-open-btn")
                                .px(px(14.0))
                                .py(px(8.0))
                                .rounded(px(4.0))
                                .bg(c(theme::ACCENT_DIM))
                                .border_1()
                                .border_color(c(theme::ACCENT))
                                .text_size(px(12.0))
                                .text_color(c(theme::ACCENT))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(theme::BG_HOVER)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| this.open_binary_dialog(cx)),
                                )
                                .child("Open Binary File (Ctrl+O)"),
                        )
                        .when(!self.state.recent_files.is_empty(), |d| {
                            d.child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .pt(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(c(theme::TEXT_MUTED))
                                            .child("QUICK OPEN"),
                                    )
                                    .children(self.state.recent_files.iter().enumerate().map(|(i, r)| {
                                        let p = r.path.clone();
                                        div()
                                            .id(("recent-bin", i))
                                            .px(px(10.0))
                                            .py(px(6.0))
                                            .rounded(px(3.0))
                                            .bg(c(theme::BG_SURFACE))
                                            .border_1()
                                            .border_color(c(theme::BORDER_SUBTLE))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .cursor_pointer()
                                            .hover(|s| s.bg(c(theme::BG_HOVER)))
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _ev, _w, cx| {
                                                    this.start_loading_binary(p.clone(), cx);
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .font_family(theme::FONT_MONO)
                                                    .text_size(px(11.5))
                                                    .text_color(c(theme::TEXT_PRIMARY))
                                                    .child(r.name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .font_family(theme::FONT_MONO)
                                                    .text_size(px(10.5))
                                                    .text_color(c(theme::TEXT_MUTED))
                                                    .child(r.summary.clone()),
                                            )
                                    })),
                            )
                        }),
                );
        };

        let img = &analysis.image;
        let sec = &img.security;
        let relro_str = match sec.relro {
            RelroLevel::Full => "FULL RELRO",
            RelroLevel::Partial => "PARTIAL RELRO",
            RelroLevel::None => "NO RELRO",
        };

        div()
            .id("overview-scroll")
            .flex_1()
            .h_full()
            .overflow_y_scroll()
            .p(px(16.0))
            .bg(c(theme::BG_BASE))
            .flex()
            .flex_col()
            .gap(px(14.0))
            // Metadata grid
            .child(
                div()
                    .p(px(14.0))
                    .bg(c(theme::BG_PANEL))
                    .border_1()
                    .border_color(c(theme::BORDER))
                    .rounded(px(4.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(13.0))
                                    .text_color(c(theme::ACCENT))
                                    .child(img.file_name.clone()),
                            )
                            .child(
                                div()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(11.0))
                                    .text_color(c(theme::TEXT_MUTED))
                                    .child(img.path.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(16.0))
                            .child(meta_kv("FORMAT", img.format.display_name()))
                            .child(meta_kv("ARCH", img.arch.display_name()))
                            .child(meta_kv("SIZE", &format_bytes(img.file_size)))
                            .child(meta_kv("ENTRY", &format!("0x{:08X}", img.entry_point)))
                            .child(meta_kv("BASE", &format!("0x{:08X}", img.image_base)))
                            .child(meta_kv("ENTROPY", &format!("{:.3}", img.overall_entropy)))
                            .child(meta_kv("FUNCTIONS", &analysis.functions.len().to_string()))
                            .child(meta_kv("STRINGS", &analysis.strings.len().to_string())),
                    )
                    // Security badges
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(6.0))
                            .child(mitigation_badge("PIE", sec.pie))
                            .child(mitigation_badge("NX", sec.nx))
                            .child(mitigation_badge(relro_str, !matches!(sec.relro, RelroLevel::None)))
                            .child(mitigation_badge("CANARY", sec.stack_canary))
                            .child(mitigation_badge("ASLR", sec.aslr))
                            .child(mitigation_badge("CFG", sec.cfg))
                            .child(mitigation_badge("STRIPPED", sec.stripped)),
                    ),
            )
            // Section Shannon Entropy chart
            .child(
                div()
                    .p(px(14.0))
                    .bg(c(theme::BG_PANEL))
                    .border_1()
                    .border_color(c(theme::BORDER))
                    .rounded(px(4.0))
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .pb(px(4.0))
                            .border_b_1()
                            .border_color(c(theme::BORDER))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(c(theme::TEXT_SECONDARY))
                                    .child("SECTION SHANNON ENTROPY (>7.20 indicates compressed/encrypted payload)"),
                            )
                            .child(
                                div()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(10.5))
                                    .text_color(c(theme::TEXT_MUTED))
                                    .child(format!("{} sections", img.sections.len())),
                            ),
                    )
                    .children(img.sections.iter().enumerate().map(|(i, s)| {
                        let ratio = (s.entropy / 8.0).clamp(0.0, 1.0) as f32;
                        let bar_col = if s.entropy > 7.2 {
                            theme::STATUS_ERR
                        } else if s.executable {
                            theme::ACCENT
                        } else {
                            theme::STATUS_OK
                        };
                        let sva = s.va;
                        div()
                            .id(("ov-sec", i))
                            .h(px(22.0))
                            .px(px(6.0))
                            .rounded(px(2.0))
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .font_family(theme::FONT_MONO)
                            .text_size(px(11.0))
                            .cursor_pointer()
                            .hover(|st| st.bg(c(theme::BG_HOVER)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev, _w, cx| {
                                    this.jump_to_va(sva, true, cx);
                                }),
                            )
                            .child(
                                div()
                                    .w(px(130.0))
                                    .overflow_x_hidden()
                                    .whitespace_nowrap()
                                    .text_color(c(theme::TEXT_PRIMARY))
                                    .child(s.name.clone()),
                            )
                            .child(
                                div()
                                    .w(px(82.0))
                                    .text_color(c(theme::SYN_ADDRESS))
                                    .child(format!("{:08x}", s.va)),
                            )
                            .child(
                                div()
                                    .w(px(76.0))
                                    .text_color(c(theme::TEXT_MUTED))
                                    .child(format_bytes(s.size)),
                            )
                            .child(
                                div()
                                    .w(px(36.0))
                                    .text_color(c(theme::TEXT_SECONDARY))
                                    .child(format!(
                                        "{}{}{}",
                                        if s.readable { 'R' } else { '-' },
                                        if s.writable { 'W' } else { '-' },
                                        if s.executable { 'X' } else { '-' }
                                    )),
                            )
                            .child(
                                div()
                                    .w(px(200.0))
                                    .h(px(8.0))
                                    .rounded(px(2.0))
                                    .bg(c(theme::BG_BASE))
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .h_full()
                                            .w(px(200.0 * ratio))
                                            .bg(c(bar_col)),
                                    ),
                            )
                            .child(
                                div()
                                    .w(px(48.0))
                                    .text_color(c(bar_col))
                                    .child(format!("{:.3}", s.entropy)),
                            )
                    })),
            )
    }

    fn render_bottom_drawer(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let tab = self.state.bottom_tab;
        let entity = cx.entity().clone();
        let scroll = self.state.bottom_scroll.clone();

        let item_count = match tab {
            BottomTab::AobSearch => self.state.aob_matches.len(),
            BottomTab::Bookmarks => self.state.annotations.bookmarks.len(),
            BottomTab::Patches => self.state.annotations.patches.len(),
            BottomTab::Log => self
                .state
                .analysis
                .as_ref()
                .map(|a| a.logs.len())
                .unwrap_or(0),
        };

        div()
            .h(px(195.0))
            .w_full()
            .bg(c(theme::BG_PANEL))
            .border_t_1()
            .border_color(c(theme::BORDER))
            .flex()
            .flex_col()
            .child(
                div()
                    .h(px(28.0))
                    .px(px(8.0))
                    .bg(c(theme::BG_SURFACE))
                    .border_b_1()
                    .border_color(c(theme::BORDER))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .children(BottomTab::ALL.iter().enumerate().map(|(i, &bt)| {
                                let active = bt == tab;
                                div()
                                    .id(("bot-tab", i))
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(2.0))
                                    .bg(if active {
                                        c(theme::ACCENT_DIM)
                                    } else {
                                        ca(theme::BG_SURFACE, 0)
                                    })
                                    .text_size(px(11.0))
                                    .text_color(if active {
                                        c(theme::ACCENT)
                                    } else {
                                        c(theme::TEXT_SECONDARY)
                                    })
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _ev, _w, cx| {
                                            this.state.bottom_tab = bt;
                                            cx.notify();
                                        }),
                                    )
                                    .child(bt.label())
                            })),
                    )
                    .when(matches!(tab, BottomTab::AobSearch), |d| {
                        d.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(div().w(px(280.0)).child(self.state.aob_input.render(
                                    "aob-bar-input",
                                    window,
                                    cx,
                                    |this, w, cx| {
                                        this.state.aob_input.focus.focus(w);
                                        cx.notify();
                                    },
                                )))
                                .child(top_btn(
                                    "aob-run-btn",
                                    if self.state.aob_scanning { "Scanning..." } else { "Scan" },
                                    false,
                                    cx.listener(|this, _ev, _w, cx| {
                                        let pat = this.state.aob_input.value.clone();
                                        if !pat.trim().is_empty() {
                                            this.start_aob_scan(pat, cx);
                                        }
                                    }),
                                )),
                        )
                    }),
            )
            .child(if item_count == 0 {
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(11.5))
                    .text_color(c(theme::TEXT_MUTED))
                    .child("No entries")
                    .into_any_element()
            } else {
                uniform_list("bottom-list", item_count, move |range: Range<usize>, _w, cx| {
                    let mut rows = Vec::with_capacity(range.len());
                    let ws_ref = entity.read(cx);
                    let s = &ws_ref.state;
                    for idx in range {
                        let e_click = entity.clone();
                        match s.bottom_tab {
                            BottomTab::AobSearch => {
                                let Some(m) = s.aob_matches.get(idx) else {
                                    continue;
                                };
                                let va = m.va;
                                let bytes_preview: String = m
                                    .matched_bytes
                                    .iter()
                                    .take(12)
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let fn_name = m
                                    .function_va
                                    .and_then(|fv| s.resolve_name_at_va(fv))
                                    .unwrap_or_else(|| "-".to_string());
                                rows.push(
                                    div()
                                        .id(("aob-row", idx))
                                        .h(px(22.0))
                                        .px(px(10.0))
                                        .flex()
                                        .items_center()
                                        .gap(px(12.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.0))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(theme::BG_HOVER)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_click.update(cx, |this, cx| {
                                                this.jump_to_va(va, true, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .text_color(c(theme::SYN_ADDRESS))
                                                .child(format!("0x{va:08x}")),
                                        )
                                        .child(
                                            div()
                                                .w(px(100.0))
                                                .text_color(c(theme::SYN_STRING))
                                                .child(m.section.clone()),
                                        )
                                        .child(
                                            div()
                                                .w(px(180.0))
                                                .text_color(c(theme::SYN_SYMBOL))
                                                .child(fn_name),
                                        )
                                        .child(
                                            div()
                                                .text_color(c(theme::TEXT_SECONDARY))
                                                .child(bytes_preview),
                                        )
                                        .into_any_element(),
                                );
                            }
                            BottomTab::Bookmarks => {
                                let Some(&va) = s.annotations.bookmarks.get(idx) else {
                                    continue;
                                };
                                let name = s
                                    .resolve_name_at_va(va)
                                    .unwrap_or_else(|| format!("0x{va:08x}"));
                                let e_del = entity.clone();
                                rows.push(
                                    div()
                                        .id(("bm-row", idx))
                                        .h(px(22.0))
                                        .px(px(10.0))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.0))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(theme::BG_HOVER)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_click.update(cx, |this, cx| {
                                                this.jump_to_va(va, true, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(12.0))
                                                .child(
                                                    div()
                                                        .text_color(c(theme::SYN_ADDRESS))
                                                        .child(format!("0x{va:08x}")),
                                                )
                                                .child(
                                                    div()
                                                        .text_color(c(theme::SYN_SYMBOL))
                                                        .child(name),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id(("bm-del", idx))
                                                .px(px(6.0))
                                                .rounded(px(2.0))
                                                .bg(c(theme::BG_ELEVATED))
                                                .text_size(px(10.0))
                                                .text_color(c(theme::TEXT_MUTED))
                                                .hover(|st| st.text_color(c(theme::STATUS_ERR)))
                                                .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                                    cx.stop_propagation();
                                                    e_del.update(cx, |this, cx| {
                                                        this.toggle_bookmark(va, cx);
                                                    });
                                                })
                                                .child("Remove"),
                                        )
                                        .into_any_element(),
                                );
                            }
                            BottomTab::Patches => {
                                let Some(p) = s.annotations.patches.get(idx) else {
                                    continue;
                                };
                                let va = p.va;
                                let orig = p
                                    .original
                                    .iter()
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let pat = p
                                    .patched
                                    .iter()
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let e_rev = entity.clone();
                                rows.push(
                                    div()
                                        .id(("pat-row", idx))
                                        .h(px(22.0))
                                        .px(px(10.0))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.0))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(theme::BG_HOVER)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_click.update(cx, |this, cx| {
                                                this.jump_to_va(va, true, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(12.0))
                                                .child(
                                                    div()
                                                        .text_color(c(theme::SYN_ADDRESS))
                                                        .child(format!("0x{va:08x}")),
                                                )
                                                .child(
                                                    div()
                                                        .text_color(c(theme::STATUS_ERR))
                                                        .child(orig),
                                                )
                                                .child(div().text_color(c(theme::TEXT_MUTED)).child("->"))
                                                .child(
                                                    div()
                                                        .text_color(c(theme::STATUS_OK))
                                                        .child(pat),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id(("pat-rev", idx))
                                                .px(px(6.0))
                                                .rounded(px(2.0))
                                                .bg(c(theme::BG_ELEVATED))
                                                .text_size(px(10.0))
                                                .text_color(c(theme::STATUS_WARN))
                                                .hover(|st| st.bg(c(theme::BG_HOVER)))
                                                .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                                    cx.stop_propagation();
                                                    e_rev.update(cx, |this, cx| {
                                                        if idx < this.state.annotations.patches.len() {
                                                            this.state.annotations.patches.remove(idx);
                                                            this.state.dirty_project = true;
                                                            this.set_status(
                                                                format!("Reverted patch @ 0x{va:08x}"),
                                                                false,
                                                                cx,
                                                            );
                                                        }
                                                    });
                                                })
                                                .child("Revert"),
                                        )
                                        .into_any_element(),
                                );
                            }
                            BottomTab::Log => {
                                let Some(l) = s.analysis.as_ref().and_then(|a| a.logs.get(idx))
                                else {
                                    continue;
                                };
                                rows.push(
                                    div()
                                        .id(("log-row", idx))
                                        .h(px(20.0))
                                        .px(px(10.0))
                                        .flex()
                                        .items_center()
                                        .gap(px(10.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .child(
                                            div()
                                                .w(px(56.0))
                                                .text_color(c(theme::TEXT_MUTED))
                                                .child(format!("+{}ms", l.timestamp_ms)),
                                        )
                                        .child(
                                            div()
                                                .w(px(44.0))
                                                .text_color(c(theme::ACCENT))
                                                .child(l.level.clone()),
                                        )
                                        .child(
                                            div()
                                                .text_color(c(theme::TEXT_SECONDARY))
                                                .child(l.message.clone()),
                                        )
                                        .into_any_element(),
                                );
                            }
                        }
                    }
                    rows
                })
                .track_scroll(scroll)
                .flex_1()
                .w_full()
                .into_any_element()
            })
    }

    fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let va = self.state.current_va;
        let (off_str, sec_str, arch_str) = if let Some(a) = &self.state.analysis {
            let off = a
                .image
                .va_to_offset(va)
                .map(|o| format!("0x{o:08X}"))
                .unwrap_or_else(|| "-".to_string());
            let sec = a
                .image
                .section_at_va(va)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| "-".to_string());
            (off, sec, a.image.arch.display_name().to_string())
        } else {
            ("-".to_string(), "-".to_string(), "-".to_string())
        };

        let status_msg = self
            .state
            .status_banner
            .as_ref()
            .map(|(m, err)| (m.clone(), *err))
            .unwrap_or_else(|| ("Ready  |  Ctrl+K Command Palette".to_string(), false));

        div()
            .h(px(26.0))
            .w_full()
            .px(px(10.0))
            .bg(c(theme::BG_SURFACE))
            .border_t_1()
            .border_color(c(theme::BORDER))
            .flex()
            .items_center()
            .justify_between()
            .font_family(theme::FONT_MONO)
            .text_size(px(10.5))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(top_btn(
                        "nav-back",
                        "<",
                        false,
                        cx.listener(|this, _ev, _w, cx| this.nav_back(cx)),
                    ))
                    .child(top_btn(
                        "nav-fwd",
                        ">",
                        false,
                        cx.listener(|this, _ev, _w, cx| this.nav_forward(cx)),
                    ))
                    .child(
                        div()
                            .text_color(c(theme::ACCENT))
                            .child(format!("VA 0x{va:08X}")),
                    )
                    .child(
                        div()
                            .text_color(c(theme::TEXT_MUTED))
                            .child(format!("OFF {off_str}")),
                    )
                    .child(
                        div()
                            .text_color(c(theme::SYN_STRING))
                            .child(sec_str),
                    )
                    .child(
                        div()
                            .text_color(c(theme::TEXT_SECONDARY))
                            .child(arch_str),
                    ),
            )
            .child(
                div()
                    .text_color(if status_msg.1 {
                        c(theme::STATUS_ERR)
                    } else {
                        c(theme::TEXT_SECONDARY)
                    })
                    .child(status_msg.0),
            )
    }
}

fn top_btn(
    id: &'static str,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .flex_shrink_0()
        .px(px(6.0))
        .py(px(3.0))
        .rounded(px(3.0))
        .bg(if active {
            c(theme::ACCENT_DIM)
        } else {
            c(theme::BG_ELEVATED)
        })
        .border_1()
        .border_color(if active {
            c(theme::ACCENT)
        } else {
            c(theme::BORDER)
        })
        .text_size(px(11.0))
        .text_color(if active {
            c(theme::ACCENT)
        } else {
            c(theme::TEXT_PRIMARY)
        })
        .cursor_pointer()
        .hover(|s| s.bg(c(theme::BG_HOVER)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}

fn meta_kv(k: &'static str, v: &str) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(px(2.0))
        .child(
            div()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(theme::TEXT_MUTED))
                .child(k),
        )
        .child(
            div()
                .font_family(theme::FONT_MONO)
                .text_size(px(11.5))
                .text_color(c(theme::TEXT_PRIMARY))
                .child(v.to_string()),
        )
}

fn mitigation_badge(name: &'static str, enabled: bool) -> impl IntoElement {
    let col = if enabled {
        theme::STATUS_OK
    } else {
        theme::TEXT_MUTED
    };
    div()
        .px(px(7.0))
        .py(px(2.0))
        .rounded(px(3.0))
        .bg(ca(col, if enabled { 0x22 } else { 0x12 }))
        .border_1()
        .border_color(ca(col, 0x55))
        .font_family(theme::FONT_MONO)
        .text_size(px(10.0))
        .text_color(c(col))
        .child(format!("{name}: {}", if enabled { "ON" } else { "OFF" }))
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

trait DivWhen: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
}
impl DivWhen for gpui::Div {}
