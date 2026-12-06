use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::TryRecvError;
use gpui::{
    ClipboardItem, Context, FontWeight, InteractiveElement, IntoElement, KeyDownEvent, MouseButton,
    MouseDownEvent, MouseMoveEvent, MouseUpEvent, ParentElement, Render, ScrollStrategy, Styled,
    UniformListScrollHandle, Window, div, prelude::FluentBuilder, px, relative,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::ui::crash_guard::{run_guarded, spawn_guarded_thread, write_crash_log};
use crate::ui::decompile_view::render_decompile_view;
use crate::ui::disasm_view::render_disasm_view;
use crate::ui::drawer::render_bottom_drawer;
use crate::ui::graph_view::{
    center_graph_pan_x, compute_graph_layout, render_callgraph_view, render_graph_view,
};
use crate::ui::hex_view::render_hex_view;
use crate::ui::inspector::render_inspector;
use crate::ui::modals::{
    collect_modal_xrefs, filtered_palette_indices, palette_commands, render_modal_overlay,
};
use crate::ui::nav_band::render_nav_band;
use crate::ui::overview_view::render_overview_view;
use crate::ui::sidebar::render_sidebar;
use crate::ui::state::{
    ActiveMenu, ActiveModal, BgEvent, BottomTab, ConsoleLine, DisasmRow, DragSplitter,
    LaunchOptions, RecentBinary, SearchMode, SearchResultRow, SidebarTab, SortField, UndoAction,
    ViewMode, WorkspaceState, default_local_types,
};
use crate::ui::text_input::{TextInputOutcome, TextInputState};
use crate::ui::theme::{self, ThemeId, c, ca};
use crate::ui::titlebar::{render_menu_dropdown_overlay, render_titlebar};
use crate::ui::types_view::render_types_view;
use void_reverse::core::analyzer::{analyze_binary, reanalyze_after_patches, scan_aob};
use void_reverse::core::loader::load_binary;
use void_reverse::core::project::{
    export_disasm_asm as core_export_disasm_asm, export_ghidra_python, export_ida_idc,
    export_patched_binary, export_symbols_json as core_export_symbols_json, load_project,
    save_project,
};
use void_reverse::core::search::{search_immediate, search_instructions, search_text};
use void_reverse::core::signatures::generate_signature;
use void_reverse::core::types::{
    AnalysisProgress, AnalysisResult, AnalysisStage, Architecture, BytePatch, ProjectAnnotations,
};
use void_reverse::decompiler::{decompile_function, export_all_to_c_file, export_header_h};
use void_reverse::updater::{
    APP_VERSION, ReleaseInfo, UpdateCheckOutcome, UpdateCoordinator, UpdateProgress,
    UpdateReason, UpdateStage, UpdateStatus, UpdaterConfig, now_unix_secs,
};

const MAX_CONSOLE_LINES: usize = 1000;
const MAX_RECENT_FILES: usize = 8;

#[derive(Debug, Default, Serialize, Deserialize)]
struct UiPrefs {
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    recent_files: Vec<RecentBinary>,
}

fn ui_prefs_path() -> Option<PathBuf> {
    if let Some(local) = std::env::var_os("LOCALAPPDATA")
        && !local.is_empty()
    {
        return Some(PathBuf::from(local).join("Void-Reverse").join("ui_prefs.json"));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("Void-Reverse").join("ui_prefs.json"));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".config").join("Void-Reverse").join("ui_prefs.json"))
}

fn load_ui_prefs() -> UiPrefs {
    let Some(path) = ui_prefs_path() else {
        return UiPrefs::default();
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return UiPrefs::default();
    };
    let mut prefs: UiPrefs = serde_json::from_str(&raw).unwrap_or_default();
    prefs.recent_files.truncate(MAX_RECENT_FILES);
    prefs
}

fn save_ui_prefs(theme: ThemeId, recent_files: &[RecentBinary]) -> std::io::Result<()> {
    let Some(path) = ui_prefs_path() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let prefs = UiPrefs {
        theme: Some(theme.cli_name().to_string()),
        recent_files: recent_files.iter().take(MAX_RECENT_FILES).cloned().collect(),
    };
    let payload = serde_json::to_vec_pretty(&prefs)
        .map_err(|e| std::io::Error::other(format!("serialize ui_prefs: {e}")))?;
    let tmp_path = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp_path, &payload)?;
    if let Err(first_err) = std::fs::rename(&tmp_path, &path) {
        if path.exists() {
            let _ = std::fs::remove_file(&path);
            if let Err(second_err) = std::fs::rename(&tmp_path, &path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(second_err);
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(first_err);
        }
    }
    Ok(())
}

pub(crate) fn modal_placeholder_for(modal: &ActiveModal, arch: Option<&Architecture>) -> String {
    match modal {
        ActiveModal::CommandPalette => {
            "Filter commands (e.g. export, graph, theme, sig)...".to_string()
        }
        ActiveModal::GoTo => "0x1c8ac0, off:0x200, or symbol name...".to_string(),
        ActiveModal::Xrefs(_) => "Filter xrefs by VA, function, or kind...".to_string(),
        ActiveModal::Rename(_) => "Enter new identifier...".to_string(),
        ActiveModal::Comment(_) => "Enter inline comment...".to_string(),
        ActiveModal::Retype(_) => "int64_t func_name(void* ctx, int flags)".to_string(),
        ActiveModal::AddStruct => "struct Name { uint32_t field; };".to_string(),
        ActiveModal::AobScan => format!("e.g. {}", theme::arch_aob_example(arch)),
        ActiveModal::TextSearch => "Enter text or string substring...".to_string(),
        ActiveModal::PatchBytes(_) => "Space-separated hex bytes (e.g. 90 90 90)...".to_string(),
        _ => String::new(),
    }
}

fn parse_immediate_query(raw: &str) -> Option<i64> {
    let q = raw.trim();
    if q.is_empty() {
        return None;
    }
    if let Some(neg) = q.strip_prefix('-') {
        let neg = neg.trim();
        if let Some(h) = neg.strip_prefix("0x").or_else(|| neg.strip_prefix("0X")) {
            return u64::from_str_radix(h, 16)
                .ok()
                .map(|v| (v as i64).wrapping_neg());
        }
        return q.parse::<i64>().ok();
    }
    if let Some(h) = q.strip_prefix("0x").or_else(|| q.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok().map(|v| v as i64);
    }
    q.parse::<i64>()
        .ok()
        .or_else(|| q.parse::<u64>().ok().map(|v| v as i64))
}

pub struct VoidWorkspace {
    pub state: WorkspaceState,
    mcp_bridge: Option<crate::ui::mcp_bridge::McpBridgeHandle>,
}

impl VoidWorkspace {
    pub fn new(launch: LaunchOptions, cx: &mut Context<Self>) -> Self {
        let ui_prefs = load_ui_prefs();
        let initial_theme = launch
            .theme
            .or_else(|| ui_prefs.theme.as_deref().and_then(ThemeId::from_cli))
            .unwrap_or(ThemeId::Carbon);
        theme::set_active_theme(initial_theme);

        let updater_config = UpdaterConfig::load_default();
        let initial_coordinator = Arc::new(UpdateCoordinator::new(updater_config.clone()));
        let update_backend = initial_coordinator.detect_backend();
        let initial_update_status = if let Some(pending) =
            initial_coordinator.pending_velopack_restart()
        {
            let notes = if pending.NotesMarkdown.trim().is_empty() {
                "A previously staged update is pending restart. Click Update to refresh and restart."
                    .to_string()
            } else {
                pending.NotesMarkdown
            };
            UpdateStatus::Available(ReleaseInfo {
                version: pending.Version.clone(),
                tag_name: format!("v{}", pending.Version),
                name: format!("Void-Reverse v{}", pending.Version),
                published_at: String::new(),
                release_notes: notes,
                html_url: format!(
                    "https://github.com/{}/{}/releases",
                    updater_config.repo_owner, updater_config.repo_name
                ),
                is_prerelease: pending.Version.contains('-'),
                download_size: (pending.Size > 0).then_some(pending.Size),
                backend: update_backend,
                asset_name: pending.FileName,
                download_url: String::new(),
                sha256: (!pending.SHA256.is_empty()).then_some(pending.SHA256),
                reason: UpdateReason::NewerVersion,
                is_delta: false,
            })
        } else {
            UpdateStatus::Idle
        };

        let state = WorkspaceState {
            analysis: None,
            original_image: None,
            annotations: ProjectAnnotations::default(),
            project_path: None,
            pending_project_to_load: None,
            dirty_project: false,
            theme: initial_theme,
            active_menu: ActiveMenu::None,
            show_sidebar: true,
            show_inspector: true,
            show_bottom: false,
            show_nav_band: true,
            show_bytes_in_disasm: true,
            show_stack_delta: false,
            sync_views: true,
            demangle_names: true,
            sidebar_width: 272.0,
            inspector_width: 280.0,
            drawer_height: 200.0,
            split_ratio: 0.50,
            drag_splitter: DragSplitter::None,
            drag_origin_px: 0.0,
            drag_initial_val: 0.0,
            is_analyzing: false,
            progress: None,
            bg_rxs: Vec::new(),
            status_banner: None,
            export_progress: None,
            export_by_va: FxHashMap::default(),
            plt_by_va: FxHashMap::default(),
            plt_by_name: FxHashMap::default(),
            view_mode: ViewMode::Overview,
            current_va: 0,
            selected_func_va: None,
            nav_back: Vec::new(),
            nav_forward: Vec::new(),
            synced_vas: FxHashSet::default(),
            selected_token: None,
            nav_band_min_va: 0,
            nav_band_max_va: 0,
            nav_band_buckets: Vec::new(),
            nav_band_hover: None,
            sidebar_tab: SidebarTab::Functions,
            sort_field: SortField::Va,
            sort_asc: true,
            sidebar_filter: TextInputState::new("Filter symbol, VA, string...", true, cx.focus_handle()),
            filtered_func_indices: Vec::new(),
            filtered_export_indices: Vec::new(),
            filtered_import_indices: Vec::new(),
            filtered_string_indices: Vec::new(),
            filtered_name_entries: Vec::new(),
            sidebar_scroll: UniformListScrollHandle::default(),
            disasm_rows: Vec::new(),
            disasm_scroll: UniformListScrollHandle::default(),
            decompile_cache: FxHashMap::default(),
            active_decompiled: None,
            decompile_scroll: UniformListScrollHandle::default(),
            highlighted_decompile_line: None,
            custom_prototypes: FxHashMap::default(),
            local_types: default_local_types(),
            selected_type_index: 0,
            types_filter: TextInputState::new("Filter types...", true, cx.focus_handle()),
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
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
            search_mode: SearchMode::Aob,
            aob_input: TextInputState::new(
                "Pattern / text / immediate / mnemonic...",
                true,
                cx.focus_handle(),
            ),
            aob_matches: Vec::new(),
            search_results: Vec::new(),
            aob_scanning: false,
            bottom_scroll: UniformListScrollHandle::default(),
            console_input: TextInputState::new("help | goto 0x... | sig | info | patch ...", true, cx.focus_handle()),
            console_lines: vec![ConsoleLine {
                is_cmd: false,
                is_err: false,
                text: "Void-Reverse Console ready. Type help for commands.".to_string(),
            }],
            modal: ActiveModal::None,
            modal_input: TextInputState::new("", true, cx.focus_handle()),
            modal_selected_idx: 0,
            sigmaker_pattern: String::new(),
            sigmaker_matches: 0,
            sigmaker_error: None,
            recent_files: ui_prefs.recent_files,
            root_focus: cx.focus_handle(),
            pending_launch: Some(launch.clone()),
            updater_config,
            update_backend,
            update_status: initial_update_status,
            update_busy: false,
            checked_update: None,
            staged_update: None,
            update_apply_on_exit_armed: false,
            active_update_coordinator: Some(initial_coordinator),
        };

        let mut ws = Self {
            state,
            mcp_bridge: None,
        };
        ws.state.sync_local_types_from_db();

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
        if let Some(m) = launch.modal
            && launch.binary_path.is_none()
        {
            ws.state.modal_input.placeholder = modal_placeholder_for(&m, None);
            ws.state.modal = m;
        }
        if let Some(path) = launch.binary_path {
            ws.start_loading_binary(path, cx);
        }
        if !launch.disable_auto_update && !UpdaterConfig::is_auto_update_disabled_by_env() {
            if ws.state.updater_config.should_auto_check(now_unix_secs()) {
                ws.start_update_check(false, cx);
            }
            ws.spawn_periodic_update_checker(cx);
        }
        if !launch.disable_mcp_bridge && !crate::ui::mcp_bridge::is_bridge_disabled_by_env() {
            match crate::ui::mcp_bridge::McpBridgeHandle::start_default() {
                Ok((handle, cmd_rx)) => {
                    let quit_handle = handle.clone();
                    cx.on_app_quit(move |_, _| {
                        quit_handle.shutdown();
                        async {}
                    })
                    .detach();
                    ws.mcp_bridge = Some(handle);
                    ws.spawn_mcp_bridge_task(cmd_rx, cx);
                }
                Err(e) => {
                    log::warn!("MCP GUI bridge failed to start: {e}");
                }
            }
        }
        ws
    }

    fn spawn_mcp_bridge_task(
        &self,
        cmd_rx: crossbeam_channel::Receiver<crate::ui::mcp_bridge::BridgeCommand>,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |this, cx| {
            loop {
                let rx_step = cmd_rx.clone();
                let next = cx
                    .background_executor()
                    .spawn(async move { rx_step.recv() })
                    .await;
                let Ok(cmd) = next else {
                    break;
                };
                let alive = this
                    .update(cx, |ws, cx| {
                        let reply = crate::ui::mcp_bridge::dispatch_workspace_command(
                            ws,
                            &cmd.method,
                            &cmd.params,
                            cx,
                        );
                        let _ = cmd.reply_tx.send(reply);
                    })
                    .is_ok();
                if !alive {
                    break;
                }
            }
        })
        .detach();
    }

    fn spawn_periodic_update_checker(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(300))
                    .await;

                let keep_alive = this
                    .update(cx, |ws, cx| {
                        if !ws.state.updater_config.auto_check_on_startup || ws.state.update_busy {
                            return true;
                        }
                        if matches!(
                            ws.state.update_status,
                            UpdateStatus::Available(_)
                                | UpdateStatus::Downloading { .. }
                                | UpdateStatus::ReadyToApply { .. }
                        ) {
                            return true;
                        }
                        if ws.state.updater_config.should_auto_check(now_unix_secs()) {
                            ws.start_update_check(false, cx);
                        }
                        true
                    })
                    .unwrap_or(false);
                if !keep_alive {
                    break;
                }
            }
        })
        .detach();
    }

    pub fn open_update_modal_and_check(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_modal(ActiveModal::Update, window, cx);
        if !self.state.update_busy
            && matches!(
                self.state.update_status,
                UpdateStatus::Idle | UpdateStatus::UpToDate { .. } | UpdateStatus::Error { .. }
            )
        {
            self.start_update_check(true, cx);
        }
    }

    pub fn start_update_check(&mut self, manual: bool, cx: &mut Context<Self>) {
        if self.state.update_busy {
            return;
        }
        let coordinator = Arc::new(UpdateCoordinator::new(self.state.updater_config.clone()));
        self.state.update_backend = coordinator.detect_backend();
        self.state.active_update_coordinator = Some(coordinator.clone());
        self.state.update_busy = true;
        if manual
            || !matches!(
                self.state.update_status,
                UpdateStatus::ReadyToApply { .. } | UpdateStatus::Downloading { .. }
            )
        {
            self.state.update_status = UpdateStatus::Checking;
        }

        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.push_bg_receiver(rx, cx);

        if let Err(e) = spawn_guarded_thread("void-update-check", move || {
            match run_guarded("check_for_updates", || coordinator.check_for_updates()) {
                Ok(Ok(outcome)) => {
                    let _ = tx.send(BgEvent::UpdateCheckFinished { outcome, manual });
                }
                Ok(Err(err)) => {
                    let _ = tx.send(BgEvent::UpdateError {
                        message: err.to_string(),
                        retryable: err.is_retryable(),
                        rate_limit_reset_unix: err.rate_limit_reset_unix(),
                        manual,
                    });
                }
                Err(panic_info) => {
                    let _ = tx.send(BgEvent::WorkerPanic {
                        task: "Update Check".to_string(),
                        cause: panic_info.cause,
                        details: format!(
                            "Location: {}\n\n{}",
                            panic_info.location, panic_info.backtrace
                        ),
                        log_path: panic_info.log_path,
                    });
                }
            }
        }) {
            self.state.update_busy = false;
            self.state.update_status = UpdateStatus::Error {
                message: format!("Failed to spawn update worker: {e}"),
                retryable: true,
                rate_limit_reset_unix: None,
            };
        }
        cx.notify();
    }

    pub fn start_update_download(&mut self, cx: &mut Context<Self>) {
        if self.state.update_busy {
            return;
        }
        let Some(checked) = self.state.checked_update.clone() else {
            self.start_update_check(true, cx);
            return;
        };

        let coordinator = self
            .state
            .active_update_coordinator
            .clone()
            .unwrap_or_else(|| Arc::new(UpdateCoordinator::new(self.state.updater_config.clone())));
        self.state.active_update_coordinator = Some(coordinator.clone());
        self.state.update_busy = true;

        let info = checked.info.clone();
        self.state.update_status = UpdateStatus::Downloading {
            info: info.clone(),
            progress: UpdateProgress::new(
                UpdateStage::Downloading,
                0.0,
                0,
                info.download_size,
                format!("Downloading {}...", info.asset_name),
            ),
        };

        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.push_bg_receiver(rx, cx);
        let tx_prog = tx.clone();

        if let Err(e) = spawn_guarded_thread("void-update-download", move || {
            match run_guarded("download_and_stage", || {
                coordinator.download_and_stage(&checked, |progress| {
                    let _ = tx_prog.send(BgEvent::UpdateProgress {
                        info: info.clone(),
                        progress,
                    });
                })
            }) {
                Ok(Ok(staged)) => {
                    let _ = tx.send(BgEvent::UpdateStaged(Box::new(staged)));
                }
                Ok(Err(err)) => {
                    let _ = tx.send(BgEvent::UpdateError {
                        message: err.to_string(),
                        retryable: err.is_retryable(),
                        rate_limit_reset_unix: err.rate_limit_reset_unix(),
                        manual: true,
                    });
                }
                Err(panic_info) => {
                    let _ = tx.send(BgEvent::WorkerPanic {
                        task: "Update Download".to_string(),
                        cause: panic_info.cause,
                        details: format!(
                            "Location: {}\n\n{}",
                            panic_info.location, panic_info.backtrace
                        ),
                        log_path: panic_info.log_path,
                    });
                }
            }
        }) {
            self.state.update_busy = false;
            self.state.update_status = UpdateStatus::Error {
                message: format!("Failed to spawn update download worker: {e}"),
                retryable: true,
                rate_limit_reset_unix: None,
            };
        }
        cx.notify();
    }

    pub fn apply_staged_update(&mut self, restart: bool, cx: &mut Context<Self>) {
        if self.state.update_apply_on_exit_armed {
            if restart {
                cx.quit();
            }
            return;
        }
        let Some(staged) = self.state.staged_update.clone() else {
            self.set_status("No staged update ready to apply", true, cx);
            return;
        };

        let coordinator = self
            .state
            .active_update_coordinator
            .clone()
            .unwrap_or_else(|| Arc::new(UpdateCoordinator::new(self.state.updater_config.clone())));

        let res = if restart {
            coordinator.prepare_apply_and_restart(&staged)
        } else {
            coordinator.prepare_apply_on_exit(&staged)
        };

        match res {
            Ok(()) => {
                if restart {
                    cx.quit();
                } else {
                    self.state.update_apply_on_exit_armed = true;
                    self.set_status(
                        format!(
                            "Update v{} armed — will install automatically on exit",
                            staged.info.version
                        ),
                        false,
                        cx,
                    );
                }
            }
            Err(err) => {
                self.state.update_status = UpdateStatus::Error {
                    message: err.to_string(),
                    retryable: err.is_retryable(),
                    rate_limit_reset_unix: err.rate_limit_reset_unix(),
                };
                self.set_status(format!("Failed to apply update: {err}"), true, cx);
            }
        }
    }

    pub fn skip_available_update(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let skipped = match &self.state.update_status {
            UpdateStatus::Available(info) => Some(info.version.clone()),
            _ => self
                .state
                .checked_update
                .as_ref()
                .map(|c| c.info.version.clone()),
        };
        let Some(ver) = skipped else {
            return;
        };
        self.state.updater_config.skipped_version = Some(ver.clone());
        let save_err = self.state.updater_config.save_default().err();
        self.state.checked_update = None;
        self.state.update_status = UpdateStatus::UpToDate {
            checked_at: self.state.updater_config.last_checked_unix,
            current_version: self.current_update_version(),
        };
        self.close_modal(window, cx);
        if let Some(e) = save_err {
            self.set_status(
                format!("Skipped update v{ver}, but failed to save settings: {e}"),
                true,
                cx,
            );
        } else {
            self.set_status(format!("Skipped update v{ver}"), false, cx);
        }
    }

    pub fn current_update_version(&self) -> String {
        self.state
            .active_update_coordinator
            .as_ref()
            .map(|coord| coord.current_version())
            .unwrap_or_else(|| APP_VERSION.to_string())
    }

    pub fn clear_skipped_version(&mut self, cx: &mut Context<Self>) {
        self.state.updater_config.skipped_version = None;
        if let Err(e) = self.state.updater_config.save_default() {
            self.set_status(
                format!("Failed to save updater settings: {e}"),
                true,
                cx,
            );
            return;
        }
        self.set_status("Cleared skipped update version", false, cx);
    }

    pub fn toggle_auto_check_updates(&mut self, cx: &mut Context<Self>) {
        self.state.updater_config.auto_check_on_startup =
            !self.state.updater_config.auto_check_on_startup;
        let enabled = self.state.updater_config.auto_check_on_startup;
        if let Err(e) = self.state.updater_config.save_default() {
            self.set_status(format!("Failed to save updater settings: {e}"), true, cx);
            return;
        }
        self.set_status(
            format!(
                "Auto-check for updates: {}",
                if enabled { "enabled" } else { "disabled" }
            ),
            false,
            cx,
        );
    }

    pub fn toggle_auto_download_updates(&mut self, cx: &mut Context<Self>) {
        self.state.updater_config.auto_download = !self.state.updater_config.auto_download;
        let enabled = self.state.updater_config.auto_download;
        if let Err(e) = self.state.updater_config.save_default() {
            self.set_status(format!("Failed to save updater settings: {e}"), true, cx);
            return;
        }
        self.set_status(
            format!(
                "Auto-download updates: {}",
                if enabled { "enabled" } else { "disabled" }
            ),
            false,
            cx,
        );
    }

    pub fn toggle_update_prereleases(&mut self, cx: &mut Context<Self>) {
        self.state.updater_config.allow_prereleases =
            !self.state.updater_config.allow_prereleases;
        let enabled = self.state.updater_config.allow_prereleases;
        if let Err(e) = self.state.updater_config.save_default() {
            self.set_status(format!("Failed to save updater settings: {e}"), true, cx);
            return;
        }
        self.set_status(
            format!(
                "Pre-release updates: {}",
                if enabled { "enabled" } else { "disabled" }
            ),
            false,
            cx,
        );
    }

    pub fn set_theme(&mut self, id: ThemeId, cx: &mut Context<Self>) {
        self.state.theme = id;
        theme::set_active_theme(id);
        if let Err(e) = save_ui_prefs(id, &self.state.recent_files) {
            self.set_status(
                format!("Theme: {} (could not persist prefs: {e})", id.label()),
                true,
                cx,
            );
            return;
        }
        self.set_status(format!("Theme: {}", id.label()), false, cx);
    }

    pub fn set_status(&mut self, msg: impl Into<String>, is_err: bool, cx: &mut Context<Self>) {
        self.state.status_banner = Some((msg.into(), is_err));
        cx.notify();
    }

    #[allow(dead_code)]
    pub fn select_token(&mut self, token: Option<String>, cx: &mut Context<Self>) {
        self.state.selected_token = token;
        cx.notify();
    }

    pub fn show_error_report(
        &mut self,
        title: impl Into<String>,
        cause: impl Into<String>,
        details: impl Into<String>,
        log_path: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let title = title.into();
        let cause = cause.into();
        let details = details.into();
        let final_log = log_path.or_else(|| write_crash_log(&title, &cause, &details));
        self.state.status_banner = Some((format!("{title}: {cause}"), true));
        self.state.modal = ActiveModal::ErrorReport {
            title,
            cause,
            details,
            log_path: final_log,
        };
        cx.notify();
    }

    pub fn open_binary_dialog(&mut self, cx: &mut Context<Self>) {
        let picked = rfd::FileDialog::new()
            .set_title("Open Binary (ELF / PE / Mach-O / Raw)")
            .add_filter(
                "Binaries",
                &["so", "exe", "dll", "sys", "dylib", "bin", "o", "elf"],
            )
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

        // Guard against opening decompiled .so.c / .c / .h / text source files as raw executables
        let lower = path.to_ascii_lowercase();
        let p = Path::new(&path);
        let file_name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&path)
            .to_string();

        if lower.ends_with(".h") || lower.ends_with(".hpp") {
            let meta_len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            if meta_len > 0 && meta_len <= 2 * 1024 * 1024
                && let Ok(src) = std::fs::read_to_string(p)
            {
                match self.state.annotations.types_db.parse_and_add_c_decl(&src) {
                    Ok(names) if !names.is_empty() => {
                        self.state.sync_local_types_from_db();
                        self.state.view_mode = ViewMode::Types;
                        self.state.dirty_project = true;
                        self.set_status(
                            format!("Imported {} type(s) from {file_name}", names.len()),
                            false,
                            cx,
                        );
                        return;
                    }
                    _ => {}
                }
            }
            self.show_error_report(
                "Unsupported File Type (C Header)",
                format!(
                    "{file_name} is a C/C++ header file, not an executable binary (ELF/PE/Mach-O)."
                ),
                format!(
                    "File: {path}\nSize: {meta_len} bytes\n\n\
                     Tip: Use Types -> Add Struct to import small C struct definitions, or open the compiled .so/.exe/.dll binary."
                ),
                None,
                cx,
            );
            return;
        }

        if lower.ends_with(".so.c")
            || lower.ends_with(".c")
            || lower.ends_with(".cpp")
            || lower.ends_with(".cc")
            || lower.ends_with(".txt")
            || lower.ends_with(".md")
            || lower.ends_with(".json")
            || lower.ends_with(".idc")
            || lower.ends_with(".py")
        {
            let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            self.show_error_report(
                "Cannot Open Source/Text File as Binary",
                format!(
                    "{file_name} is a source/text file, not a compiled executable binary (ELF, PE, or Mach-O)."
                ),
                format!(
                    "File: {path}\nSize: {sz} bytes\n\n\
                     Cause: Opening exported .so.c or text files directly as raw machine code is blocked to prevent invalid disassembly and crashes.\n\
                     Action: Open the original .so, .exe, .dll, or .dylib binary instead."
                ),
                None,
                cx,
            );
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
        self.state.search_results.clear();
        self.state.synced_vas.clear();
        self.state.selected_token = None;

        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.push_bg_receiver(rx, cx);

        let path_clone = path.clone();
        if let Err(e) = spawn_guarded_thread("void-analyzer", move || {
            let guarded = run_guarded("load_and_analyze", || {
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
                res
            });

            match guarded {
                Ok(res) => {
                    let _ = tx.send(BgEvent::AnalysisFinished(
                        res.map_err(|e| format!("{e:#}")),
                    ));
                }
                Err(panic_info) => {
                    let _ = tx.send(BgEvent::WorkerPanic {
                        task: format!("Binary Analysis ({path_clone})"),
                        cause: panic_info.cause,
                        details: format!(
                            "Location: {}\n\n{}",
                            panic_info.location, panic_info.backtrace
                        ),
                        log_path: panic_info.log_path,
                    });
                }
            }
        }) {
            self.state.is_analyzing = false;
            self.state.progress = None;
            self.show_error_report(
                "Thread Spawn Failed",
                format!("Failed to launch analyzer thread: {e}"),
                format!("Target file: {path}"),
                None,
                cx,
            );
            return;
        }

        cx.notify();
    }

    fn push_bg_receiver(&mut self, rx: crossbeam_channel::Receiver<BgEvent>, cx: &mut Context<Self>) {
        let needs_poller = self.state.bg_rxs.is_empty();
        self.state.bg_rxs.push(rx);
        if needs_poller {
            self.spawn_bg_poller(cx);
        }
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
        if self.state.bg_rxs.is_empty() {
            return false;
        }

        let mut changed = false;
        let mut events = Vec::new();
        let mut alive = Vec::with_capacity(self.state.bg_rxs.len());

        for rx in self.state.bg_rxs.drain(..) {
            let mut keep = true;
            loop {
                match rx.try_recv() {
                    Ok(ev) => {
                        let is_terminal = matches!(
                            ev,
                            BgEvent::AnalysisFinished(_)
                                | BgEvent::AobFinished(_)
                                | BgEvent::ExportFinished(_)
                                | BgEvent::UpdateCheckFinished { .. }
                                | BgEvent::UpdateStaged(_)
                                | BgEvent::UpdateError { .. }
                                | BgEvent::WorkerPanic { .. }
                        );
                        events.push(ev);
                        if is_terminal {
                            keep = false;
                            break;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        keep = false;
                        break;
                    }
                }
            }
            if keep {
                alive.push(rx);
            }
        }
        self.state.bg_rxs = alive;

        for ev in events {
            changed = true;
            match ev {
                BgEvent::AnalysisProgress(p) => {
                    self.state.progress = Some(p);
                }
                BgEvent::AnalysisFinished(res) => {
                    self.state.is_analyzing = false;
                    self.state.progress = None;
                    match res {
                        Ok(analysis) => self.on_analysis_ready(analysis, cx),
                        Err(err) => self.show_error_report(
                            "Binary Load / Analysis Error",
                            err.clone(),
                            format!("Background loader/analyzer returned an error:\n{err}"),
                            None,
                            cx,
                        ),
                    }
                }
                BgEvent::AobFinished(res) => {
                    self.state.aob_scanning = false;
                    match res {
                        Ok(matches) => {
                            let cnt = matches.len();
                            self.state.aob_matches = matches;
                            self.state.search_mode = SearchMode::Aob;
                            self.state.show_bottom = true;
                            self.state.bottom_tab = BottomTab::AobSearch;
                            self.set_status(format!("AOB scan: {cnt} matches"), false, cx);
                        }
                        Err(e) => self.show_error_report(
                            "AOB Pattern Scan Error",
                            e.clone(),
                            format!("AOB search failed:\n{e}"),
                            None,
                            cx,
                        ),
                    }
                }
                BgEvent::ExportProgress(pct, msg) => {
                    self.state.export_progress = Some((pct, msg));
                }
                BgEvent::ExportFinished(res) => {
                    self.state.export_progress = None;
                    match res {
                        Ok((out, funcs, ms)) => {
                            self.set_status(
                                format!("Exported {funcs} functions to {out} in {ms} ms"),
                                false,
                                cx,
                            );
                        }
                        Err(e) => self.show_error_report(
                            "C Export Failed",
                            e.clone(),
                            format!("Full Pseudo-C export encountered an error:\n{e}"),
                            None,
                            cx,
                        ),
                    }
                }
                BgEvent::StatusToast(res) => match res {
                    Ok(msg) => self.set_status(msg, false, cx),
                    Err(e) => self.set_status(e, true, cx),
                },
                BgEvent::UpdateCheckFinished { outcome, manual } => {
                    self.state.update_busy = false;
                    self.state.updater_config.record_checked_now();
                    let _ = self.state.updater_config.save_default();

                    match outcome {
                        UpdateCheckOutcome::UpToDate {
                            checked_at,
                            current_version,
                            backend,
                        } => {
                            self.state.update_backend = backend;
                            self.state.checked_update = None;
                            if !matches!(self.state.update_status, UpdateStatus::ReadyToApply { .. })
                            {
                                self.state.update_status = UpdateStatus::UpToDate {
                                    checked_at,
                                    current_version: current_version.clone(),
                                };
                            }
                            if manual {
                                self.set_status(
                                    format!("Void-Reverse v{current_version} is up to date"),
                                    false,
                                    cx,
                                );
                            }
                        }
                        UpdateCheckOutcome::RemoteIsEmpty {
                            checked_at,
                            backend,
                        } => {
                            self.state.update_backend = backend;
                            self.state.checked_update = None;
                            if !matches!(self.state.update_status, UpdateStatus::ReadyToApply { .. })
                            {
                                self.state.update_status = UpdateStatus::UpToDate {
                                    checked_at,
                                    current_version: self.current_update_version(),
                                };
                            }
                            if manual {
                                self.set_status(
                                    "No published GitHub Releases found",
                                    false,
                                    cx,
                                );
                            }
                        }
                        UpdateCheckOutcome::UpdateAvailable(checked) => {
                            let info = checked.info.clone();
                            self.state.update_backend = info.backend;
                            let is_skipped =
                                self.state.updater_config.is_version_skipped(&info.version)
                                    || self.state.updater_config.is_version_skipped(&info.tag_name);
                            if !manual && is_skipped {
                                if !matches!(
                                    self.state.update_status,
                                    UpdateStatus::ReadyToApply { .. }
                                ) {
                                    self.state.update_status = UpdateStatus::UpToDate {
                                        checked_at: self.state.updater_config.last_checked_unix,
                                        current_version: self.current_update_version(),
                                    };
                                }
                            } else {
                                self.state.checked_update = Some(*checked);
                                self.state.update_status = UpdateStatus::Available(info.clone());
                                self.set_status(
                                    format!(
                                        "Update v{} available ({})",
                                        info.version,
                                        info.backend.label()
                                    ),
                                    false,
                                    cx,
                                );
                                if self.state.updater_config.auto_download && !is_skipped {
                                    self.start_update_download(cx);
                                }
                            }
                        }
                    }
                }
                BgEvent::UpdateProgress { info, progress } => {
                    self.state.update_status = UpdateStatus::Downloading { info, progress };
                }
                BgEvent::UpdateStaged(staged) => {
                    self.state.update_busy = false;
                    let info = staged.info.clone();
                    let staged_path = staged.staged_path.clone();
                    self.state.staged_update = Some(*staged);
                    self.state.update_apply_on_exit_armed = false;
                    self.state.update_status = UpdateStatus::ReadyToApply {
                        info: info.clone(),
                        staged_path,
                    };
                    self.set_status(
                        format!(
                            "Update v{} verified and staged — click Restart to Update",
                            info.version
                        ),
                        false,
                        cx,
                    );
                }
                BgEvent::UpdateError {
                    message,
                    retryable,
                    rate_limit_reset_unix,
                    manual,
                } => {
                    self.state.update_busy = false;
                    self.state.update_status = UpdateStatus::Error {
                        message: message.clone(),
                        retryable,
                        rate_limit_reset_unix,
                    };
                    if manual || matches!(self.state.modal, ActiveModal::Update) {
                        self.set_status(format!("Update check failed: {message}"), true, cx);
                    }
                }
                BgEvent::WorkerPanic {
                    task,
                    cause,
                    details,
                    log_path,
                } => {
                    self.state.is_analyzing = false;
                    self.state.progress = None;
                    self.state.aob_scanning = false;
                    self.state.export_progress = None;
                    self.state.update_busy = false;
                    self.show_error_report(
                        format!("Recovered Crash in {task}"),
                        cause,
                        details,
                        log_path,
                        cx,
                    );
                }
            }
        }

        if matches!(
            self.state.update_status,
            UpdateStatus::Checking | UpdateStatus::Downloading { .. }
        ) {
            changed = true;
        }

        if changed {
            cx.notify();
        }
        !self.state.bg_rxs.is_empty()
    }

    fn on_analysis_ready(&mut self, analysis: Arc<AnalysisResult>, cx: &mut Context<Self>) {
        let bin_path = analysis.image.path.clone();

        // Full per-binary workspace reset so prior binary project/state never leaks across opens
        self.state.project_path = None;
        self.state.dirty_project = false;
        self.state.custom_prototypes.clear();
        self.state.undo_stack.clear();
        self.state.redo_stack.clear();
        self.state.disasm_rows.clear();
        self.state.decompile_cache.clear();
        self.state.active_decompiled = None;
        self.state.highlighted_decompile_line = None;
        self.state.graph_layout = None;
        self.state.graph_selected_block = None;
        self.state.hex_selected_offset = None;
        self.state.sigmaker_pattern.clear();
        self.state.sigmaker_matches = 0;
        self.state.sigmaker_error = None;
        self.state.current_va = 0;
        self.state.selected_func_va = None;
        self.state.nav_back.clear();
        self.state.nav_forward.clear();
        self.state.nav_band_hover = None;
        self.state.selected_token = None;
        self.state.synced_vas.clear();
        self.state.aob_matches.clear();
        self.state.search_results.clear();

        // Snapshot immutable unpatched image bytes for instant in-memory patch reapply/revert
        self.state.original_image = Some(analysis.image.clone());
        self.state.aob_input.placeholder = format!(
            "{} | text | 0x40 | mnemonic*",
            theme::arch_aob_example(Some(&analysis.image.arch))
        );

        self.state.annotations = ProjectAnnotations {
            binary_path: bin_path.clone(),
            ..Default::default()
        };

        // Apply explicitly queued project (e.g. Load Project before opening binary), else sidecar
        if let Some((proj_path, proj)) = self.state.pending_project_to_load.take() {
            self.state.annotations = proj;
            self.state.project_path = Some(proj_path);
        } else {
            let vrev_sidecar = PathBuf::from(format!("{bin_path}.vrev"));
            let legacy_sidecar = PathBuf::from(format!("{bin_path}.voidproj"));
            let sidecar = if vrev_sidecar.exists() {
                Some(vrev_sidecar)
            } else if legacy_sidecar.exists() {
                Some(legacy_sidecar)
            } else {
                None
            };
            if let Some(sc) = sidecar
                && let Ok(proj) = load_project(&sc)
            {
                self.state.annotations = proj;
                self.state.project_path = Some(sc.to_string_lossy().into_owned());
            }
        }
        self.state.custom_prototypes = self.state.annotations.func_prototypes.clone();
        self.state.sync_local_types_from_db();

        // Record in recent binaries (bump reopened entry to index 0 and persist atomically)
        self.state.recent_files.retain(|r| r.path != bin_path);
        self.state.recent_files.insert(
            0,
            RecentBinary {
                path: bin_path.clone(),
                name: analysis.image.file_name.clone(),
                summary: format!(
                    "{} · {}",
                    analysis.image.format.display_name(),
                    analysis.image.arch.display_name()
                ),
            },
        );
        self.state.recent_files.truncate(MAX_RECENT_FILES);
        let _ = save_ui_prefs(self.state.theme, &self.state.recent_files);

        let initial_va = analysis
            .functions
            .iter()
            .find(|f| f.is_export && f.size >= 16)
            .or_else(|| analysis.functions.iter().find(|f| f.is_export))
            .or_else(|| analysis.function_at(analysis.image.entry_point))
            .or_else(|| analysis.functions.first())
            .map(|f| f.va)
            .unwrap_or(analysis.image.entry_point);

        let fn_cnt = analysis.functions.len();
        let str_cnt = analysis.strings.len();
        let ms = analysis.analysis_time_ms;

        self.state.analysis = Some(analysis);
        self.state.rebuild_symbol_caches();
        self.state.rebuild_nav_band();
        self.state.recompute_sidebar_filter();

        let pending = self.state.pending_launch.take();
        let target_va = pending
            .as_ref()
            .and_then(|p| p.func.as_deref())
            .and_then(|q| self.resolve_goto_query(q))
            .unwrap_or(initial_va);

        if !self.state.annotations.patches.is_empty() {
            self.reapply_live_patches_for_va(target_va);
        }

        self.state.view_mode = pending
            .as_ref()
            .and_then(|p| p.view)
            .unwrap_or(ViewMode::Split);

        let has_valid_target = self.state.analysis.as_ref().is_some_and(|a| {
            !a.functions.is_empty() || a.image.va_to_offset(target_va).is_some()
        });
        if has_valid_target {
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
            if let Some(th) = p.theme {
                self.state.theme = th;
                theme::set_active_theme(th);
            }
            if let Some(m) = p.modal {
                let resolved_modal = match m {
                    ActiveModal::Xrefs(0) => ActiveModal::Xrefs(self.state.current_va),
                    ActiveModal::Rename(0) => {
                        ActiveModal::Rename(self.state.selected_func_va.unwrap_or(self.state.current_va))
                    }
                    ActiveModal::Retype(0) => {
                        ActiveModal::Retype(self.state.selected_func_va.unwrap_or(self.state.current_va))
                    }
                    ActiveModal::PatchBytes(0) => ActiveModal::PatchBytes(self.state.current_va),
                    ActiveModal::SigMaker(0) => {
                        self.compute_sigmaker(self.state.current_va);
                        ActiveModal::SigMaker(self.state.current_va)
                    }
                    other => other,
                };
                self.state.modal_input.placeholder = modal_placeholder_for(
                    &resolved_modal,
                    self.state.analysis.as_ref().map(|a| &a.image.arch),
                );
                self.state.modal = resolved_modal;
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
        if push_history && self.state.analysis.is_some() && self.state.current_va != va {
            self.state.nav_back.push(self.state.current_va);
            self.state.nav_forward.clear();
        }
        self.state.current_va = va;
        self.state.synced_vas.clear();
        self.state.synced_vas.insert(va);

        let Some(analysis) = self.state.analysis.clone() else {
            return;
        };

        let mapped_off = analysis.image.va_to_offset(va);
        if let Some(off) = mapped_off {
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
                    let fit = (880.0 / gl.total_width.max(1.0))
                        .min(620.0 / gl.total_height.max(1.0))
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
            if self.state.sync_views {
                self.sync_decompile_highlight_for_va(va);
            }
        } else {
            // Clear stale function selection so Inspector / N / Y target `current_va`
            self.state.selected_func_va = None;
            self.state.disasm_rows.clear();
            self.state.active_decompiled = None;
            self.state.highlighted_decompile_line = None;
            self.state.graph_layout = None;
            self.state.graph_selected_block = None;
            if matches!(
                self.state.view_mode,
                ViewMode::Graph | ViewMode::Disasm | ViewMode::Decompile | ViewMode::Split
            ) && (mapped_off.is_some() || matches!(self.state.view_mode, ViewMode::Graph))
            {
                self.state.view_mode = ViewMode::Hex;
            }
        }
        cx.notify();
    }

    /// Resolves the 0-based `DecompiledFunction::lines` index for `va` cleanly
    /// (guarding against both 0-based and legacy 1-based `va_to_line` indices!).
    fn resolve_decompile_line_idx(&self, va: u64) -> Option<usize> {
        let df = self.state.active_decompiled.as_ref()?;
        if let Some(&raw_idx) = df.va_to_line.get(&va) {
            if df
                .lines
                .get(raw_idx)
                .is_some_and(|l| l.source_va == Some(va))
            {
                return Some(raw_idx);
            }
            if raw_idx > 0
                && df
                    .lines
                    .get(raw_idx - 1)
                    .is_some_and(|l| l.source_va == Some(va))
            {
                return Some(raw_idx - 1);
            }
            if raw_idx < df.lines.len() {
                return Some(raw_idx);
            }
        }
        df.lines.iter().position(|l| l.source_va == Some(va))
    }

    fn sync_decompile_highlight_for_va(&mut self, va: u64) {
        if let Some(line_idx) = self.resolve_decompile_line_idx(va) {
            self.state.highlighted_decompile_line = Some(line_idx);
            if let Some(df) = &self.state.active_decompiled {
                let vas = df.vas_for_line(line_idx);
                if !vas.is_empty() {
                    self.state.synced_vas.clear();
                    for &sva in vas {
                        self.state.synced_vas.insert(sva);
                    }
                }
            }
            self.state
                .decompile_scroll
                .scroll_to_item(line_idx, ScrollStrategy::Center);
        }
    }

    pub fn select_disasm_va(&mut self, va: u64, cx: &mut Context<Self>) {
        self.state.current_va = va;
        self.state.synced_vas.clear();
        self.state.synced_vas.insert(va);
        if let Some(analysis) = &self.state.analysis
            && let Some(off) = analysis.image.va_to_offset(va)
        {
            self.state.hex_selected_offset = Some(off);
        }
        if self.state.sync_views {
            self.sync_decompile_highlight_for_va(va);
        }
        cx.notify();
    }

    pub fn sync_disasm_to_va(&mut self, va: u64, cx: &mut Context<Self>) {
        self.state.current_va = va;
        self.state.synced_vas.clear();
        self.state.synced_vas.insert(va);
        if let Some(df) = &self.state.active_decompiled
            && let Some(line_idx) = self.state.highlighted_decompile_line
        {
            for &sva in df.vas_for_line(line_idx) {
                self.state.synced_vas.insert(sva);
            }
        }
        if let Some(analysis) = &self.state.analysis
            && let Some(off) = analysis.image.va_to_offset(va)
        {
            self.state.hex_selected_offset = Some(off);
        }
        if self.state.sync_views
            && let Some(row_idx) = self.state.disasm_rows.iter().position(|r| match r {
                DisasmRow::Insn { va: rva, .. } => *rva == va,
                _ => false,
            })
        {
            self.state
                .disasm_scroll
                .scroll_to_item(row_idx, ScrollStrategy::Center);
        }
        cx.notify();
    }

    pub fn refresh_active_decompile(&mut self, func_va: u64) {
        self.state.decompile_cache.remove(&func_va);
        self.ensure_decompiled(func_va);
    }

    pub(crate) fn ensure_decompiled(&mut self, func_va: u64) {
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

    /// Re-analyzes affected functions (disasm + CFG) using live patched bytes from the
    /// immutable in-memory original image snapshot so Disasm, CFG, Decompile, and Hex stay
    /// 100% consistent after patch or revert without synchronous disk I/O on the UI thread.
    pub(crate) fn reapply_live_patches_for_va(&mut self, va: u64) {
        let Some(analysis_arc) = self.state.analysis.as_ref() else {
            return;
        };
        let mut analysis = (**analysis_arc).clone();
        if let Some(orig) = &self.state.original_image {
            analysis.image = orig.clone();
        }
        match reanalyze_after_patches(&mut analysis, &self.state.annotations.patches) {
            Ok(touched) => {
                for fva in touched {
                    self.state.decompile_cache.remove(&fva);
                }
            }
            Err(e) => {
                self.state.status_banner =
                    Some((format!("Live patch re-analysis warning: {e}"), true));
            }
        }
        if let Some(f) = analysis.function_at(va) {
            self.state.decompile_cache.remove(&f.va);
        }
        let refreshed = Arc::new(analysis);
        self.state.analysis = Some(refreshed.clone());

        if let Some(fva) = self.state.selected_func_va {
            self.state.build_disasm_rows_for_func(fva);
            self.ensure_decompiled(fva);
            if let Some(cfg) = refreshed.cfgs.get(&fva) {
                let gl = compute_graph_layout(cfg);
                let fit = (880.0 / gl.total_width.max(1.0))
                    .min(620.0 / gl.total_height.max(1.0))
                    .clamp(0.45, 1.0);
                self.state.graph_pan_x = center_graph_pan_x(&gl, fit, 880.0);
                self.state.graph_pan_y = 20.0;
                self.state.graph_zoom = fit;
                self.state.graph_layout = Some(gl);
            }
        }
    }

    pub fn revert_patch(&mut self, idx: usize, cx: &mut Context<Self>) {
        if idx < self.state.annotations.patches.len() {
            let patch = self.state.annotations.patches.remove(idx);
            let va = patch.va;
            self.state.undo_stack.push(UndoAction::PatchRemoved {
                index: idx,
                patch,
            });
            self.state.redo_stack.clear();
            self.state.dirty_project = true;
            self.reapply_live_patches_for_va(va);
            self.set_status(format!("Reverted patch @ 0x{va:08x}"), false, cx);
        }
    }

    pub fn undo(&mut self, cx: &mut Context<Self>) {
        let Some(action) = self.state.undo_stack.pop() else {
            self.set_status("Nothing to undo", false, cx);
            return;
        };
        match action.clone() {
            UndoAction::Rename { va, prev, .. } => {
                if let Some(p) = prev {
                    self.state.annotations.renames.insert(va, p);
                } else {
                    self.state.annotations.renames.remove(&va);
                }
                self.state.decompile_cache.clear();
                self.state.recompute_sidebar_filter();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
            }
            UndoAction::Comment { va, prev, .. } => {
                if let Some(p) = prev {
                    self.state.annotations.comments.insert(va, p);
                } else {
                    self.state.annotations.comments.remove(&va);
                }
                if let Some(fva) = self.state.selected_func_va {
                    self.refresh_active_decompile(fva);
                }
            }
            UndoAction::Prototype { va, prev, .. } => {
                if let Some(p) = prev {
                    self.state.annotations.func_prototypes.insert(va, p.clone());
                    self.state.custom_prototypes.insert(va, p);
                } else {
                    self.state.annotations.func_prototypes.remove(&va);
                    self.state.custom_prototypes.remove(&va);
                }
                self.state.decompile_cache.clear();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
            }
            UndoAction::PatchAdded { patch } => {
                if let Some(pos) = self
                    .state
                    .annotations
                    .patches
                    .iter()
                    .rposition(|p| p == &patch)
                {
                    self.state.annotations.patches.remove(pos);
                    self.reapply_live_patches_for_va(patch.va);
                }
            }
            UndoAction::PatchRemoved { index, patch } => {
                let va = patch.va;
                let ins = index.min(self.state.annotations.patches.len());
                self.state.annotations.patches.insert(ins, patch);
                self.reapply_live_patches_for_va(va);
            }
        }
        self.state.redo_stack.push(action);
        self.state.dirty_project = true;
        self.set_status("Undid last action", false, cx);
    }

    pub fn redo(&mut self, cx: &mut Context<Self>) {
        let Some(action) = self.state.redo_stack.pop() else {
            self.set_status("Nothing to redo", false, cx);
            return;
        };
        match action.clone() {
            UndoAction::Rename { va, next, .. } => {
                if let Some(n) = next {
                    self.state.annotations.renames.insert(va, n);
                } else {
                    self.state.annotations.renames.remove(&va);
                }
                self.state.decompile_cache.clear();
                self.state.recompute_sidebar_filter();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
            }
            UndoAction::Comment { va, next, .. } => {
                if let Some(n) = next {
                    self.state.annotations.comments.insert(va, n);
                } else {
                    self.state.annotations.comments.remove(&va);
                }
                if let Some(fva) = self.state.selected_func_va {
                    self.refresh_active_decompile(fva);
                }
            }
            UndoAction::Prototype { va, next, .. } => {
                if let Some(n) = next {
                    self.state.annotations.func_prototypes.insert(va, n.clone());
                    self.state.custom_prototypes.insert(va, n);
                } else {
                    self.state.annotations.func_prototypes.remove(&va);
                    self.state.custom_prototypes.remove(&va);
                }
                self.state.decompile_cache.clear();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
            }
            UndoAction::PatchAdded { patch } => {
                let va = patch.va;
                self.state.annotations.patches.push(patch);
                self.reapply_live_patches_for_va(va);
            }
            UndoAction::PatchRemoved { patch, .. } => {
                if let Some(pos) = self
                    .state
                    .annotations
                    .patches
                    .iter()
                    .rposition(|p| p == &patch)
                {
                    self.state.annotations.patches.remove(pos);
                    self.reapply_live_patches_for_va(patch.va);
                }
            }
        }
        self.state.undo_stack.push(action);
        self.state.dirty_project = true;
        self.set_status("Redid action", false, cx);
    }

    pub fn nav_back(&mut self, cx: &mut Context<Self>) {
        if let Some(prev) = self.state.nav_back.pop() {
            if self.state.analysis.is_some() {
                self.state.nav_forward.push(self.state.current_va);
            }
            self.jump_to_va(prev, false, cx);
        }
    }

    pub fn nav_forward(&mut self, cx: &mut Context<Self>) {
        if let Some(next) = self.state.nav_forward.pop() {
            if self.state.analysis.is_some() {
                self.state.nav_back.push(self.state.current_va);
            }
            self.jump_to_va(next, false, cx);
        }
    }

    pub fn toggle_bookmark(&mut self, va: u64, cx: &mut Context<Self>) {
        if self.state.analysis.is_none() {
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

    pub fn run_drawer_search(&mut self, query: String, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let mode = self.state.search_mode;
        match mode {
            SearchMode::Aob => self.start_aob_scan(query, cx),
            SearchMode::Text => {
                let hits = search_text(&analysis.image, Some(&analysis), &query, false, 1500);
                self.state.search_results = hits
                    .into_iter()
                    .map(|m| SearchResultRow {
                        va: m.va,
                        section: m.section,
                        func_name: m
                            .function_va
                            .and_then(|fv| self.state.resolve_name_at_va(fv))
                            .unwrap_or_else(|| "-".to_string()),
                        preview: m.preview,
                        tag: "TXT",
                    })
                    .collect();
                let n = self.state.search_results.len();
                self.state.show_bottom = true;
                self.state.bottom_tab = BottomTab::AobSearch;
                self.set_status(format!("Text search: {n} matches"), false, cx);
            }
            SearchMode::Immediate => {
                if let Some(val) = parse_immediate_query(&query) {
                    let hits = search_immediate(&analysis, val, 1500);
                    self.state.search_results = hits
                        .into_iter()
                        .map(|m| SearchResultRow {
                            va: m.va,
                            section: m.section,
                            func_name: m
                                .function_va
                                .and_then(|fv| self.state.resolve_name_at_va(fv))
                                .unwrap_or_else(|| "-".to_string()),
                            preview: m.preview,
                            tag: "IMM",
                        })
                        .collect();
                    let n = self.state.search_results.len();
                    self.state.show_bottom = true;
                    self.state.bottom_tab = BottomTab::AobSearch;
                    self.set_status(format!("Immediate search: {n} matches"), false, cx);
                } else {
                    self.set_status("Invalid immediate integer (use decimal or 0xHEX)", true, cx);
                }
            }
            SearchMode::Instruction => {
                let hits = search_instructions(&analysis, &query, 1500);
                self.state.search_results = hits
                    .into_iter()
                    .map(|m| SearchResultRow {
                        va: m.va,
                        section: m.section,
                        func_name: m
                            .function_va
                            .and_then(|fv| self.state.resolve_name_at_va(fv))
                            .unwrap_or_else(|| "-".to_string()),
                        preview: m.preview,
                        tag: "INS",
                    })
                    .collect();
                let n = self.state.search_results.len();
                self.state.show_bottom = true;
                self.state.bottom_tab = BottomTab::AobSearch;
                self.set_status(format!("Instruction search: {n} matches"), false, cx);
            }
        }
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
        self.push_bg_receiver(rx, cx);
        if let Err(e) = spawn_guarded_thread("void-aob-scan", move || {
            match run_guarded("aob_scan", || scan_aob(&analysis.image, Some(&analysis), &pattern)) {
                Ok(res) => {
                    let _ = tx.send(BgEvent::AobFinished(res.map_err(|e| format!("{e:#}"))));
                }
                Err(panic_info) => {
                    let _ = tx.send(BgEvent::WorkerPanic {
                        task: "AOB Pattern Scan".to_string(),
                        cause: panic_info.cause,
                        details: format!(
                            "Location: {}\n\n{}",
                            panic_info.location, panic_info.backtrace
                        ),
                        log_path: panic_info.log_path,
                    });
                }
            }
        }) {
            self.state.aob_scanning = false;
            self.show_error_report(
                "AOB Thread Spawn Failed",
                format!("{e}"),
                "Unable to spawn AOB scan thread.".to_string(),
                None,
                cx,
            );
            return;
        }
        cx.notify();
    }

    pub fn compute_sigmaker(&mut self, va: u64) {
        let Some(analysis) = &self.state.analysis else {
            self.state.sigmaker_pattern.clear();
            self.state.sigmaker_matches = 0;
            self.state.sigmaker_error = Some("Load a binary first".to_string());
            return;
        };
        match generate_signature(&analysis.image, analysis, va, 32) {
            Ok(sig) => {
                self.state.sigmaker_pattern = sig.pattern;
                self.state.sigmaker_matches = sig.match_count;
                self.state.sigmaker_error = None;
            }
            Err(e) => {
                self.state.sigmaker_pattern.clear();
                self.state.sigmaker_matches = 0;
                self.state.sigmaker_error = Some(format!("{e:#}"));
            }
        }
    }

    pub fn open_sigmaker(&mut self, va: u64, window: &mut Window, cx: &mut Context<Self>) {
        self.compute_sigmaker(va);
        if let Some(err) = self.state.sigmaker_error.clone() {
            self.set_status(format!("SigMaker @ {}: {err}", theme::format_va(va, true)), true, cx);
        }
        self.open_modal(ActiveModal::SigMaker(va), window, cx);
    }

    fn trim_console_history(&mut self) {
        if self.state.console_lines.len() > MAX_CONSOLE_LINES {
            let excess = self.state.console_lines.len() - MAX_CONSOLE_LINES;
            self.state.console_lines.drain(..excess);
        }
    }

    fn push_console_reply(&mut self, text: impl Into<String>, is_err: bool) {
        self.state.console_lines.push(ConsoleLine {
            is_cmd: false,
            is_err,
            text: text.into(),
        });
        self.trim_console_history();
    }

    pub fn execute_console_command(&mut self, raw: &str, cx: &mut Context<Self>) {
        let cmd = raw.trim();
        if cmd.is_empty() {
            return;
        }
        self.state.console_lines.push(ConsoleLine {
            is_cmd: true,
            is_err: false,
            text: format!("> {cmd}"),
        });
        self.trim_console_history();
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        let verb = parts[0].to_ascii_lowercase();
        match verb.as_str() {
            "help" | "?" => {
                self.push_console_reply(
                    "Commands: help | info | goto <va|name> | sig | sections | funcs [q] | saveas | export_h | theme <carbon|ida|binja> | update [check|status] | clear",
                    false,
                );
            }
            "clear" => {
                self.state.console_lines.clear();
            }
            "saveas" => {
                self.save_project_as_dialog(cx);
                if let Some((msg, err)) = self.state.status_banner.clone() {
                    self.push_console_reply(msg, err);
                }
            }
            "export_h" => {
                self.export_header_h_dialog(cx);
                if let Some((msg, err)) = self.state.status_banner.clone() {
                    self.push_console_reply(msg, err);
                }
            }
            "info" => {
                if let Some(a) = &self.state.analysis {
                    let msg = format!(
                        "{} | {} {} | base=0x{:X} entry=0x{:X} | {} fns, {} strs, {} sections",
                        a.image.file_name,
                        a.image.format.display_name(),
                        a.image.arch.display_name(),
                        a.image.image_base,
                        a.image.entry_point,
                        a.functions.len(),
                        a.strings.len(),
                        a.image.sections.len()
                    );
                    self.push_console_reply(msg, false);
                } else {
                    self.push_console_reply("No binary loaded.", true);
                }
            }
            "goto" | "g" => {
                if let Some(&arg) = parts.get(1) {
                    if let Some(va) = self.resolve_goto_query(arg) {
                        self.jump_to_va(va, true, cx);
                        self.push_console_reply(format!("Jumped to 0x{va:08X}"), false);
                    } else {
                        self.push_console_reply(format!("Target not found: {arg}"), true);
                    }
                } else {
                    self.push_console_reply("Usage: goto <hex_va|symbol>", true);
                }
            }
            "sig" => {
                let va = self.state.current_va;
                self.compute_sigmaker(va);
                let pat = self.state.sigmaker_pattern.clone();
                let m = self.state.sigmaker_matches;
                if let Some(err) = self.state.sigmaker_error.clone() {
                    self.push_console_reply(format!("SigMaker error: {err}"), true);
                } else if pat.is_empty() {
                    self.push_console_reply("No signature generated at current VA.", true);
                } else {
                    self.push_console_reply(format!("SIG @ 0x{va:08X} ({m} matches): {pat}"), false);
                }
            }
            "sections" => {
                if let Some(a) = self.state.analysis.clone() {
                    for s in a.image.sections.iter().take(24) {
                        self.push_console_reply(
                            format!(
                                "{:<16} 0x{:08X}  size=0x{:X}  ent={:.2}",
                                s.name, s.va, s.size, s.entropy
                            ),
                            false,
                        );
                    }
                } else {
                    self.push_console_reply("No binary loaded.", true);
                }
            }
            "funcs" => {
                let filter = parts.get(1).copied().unwrap_or("").to_ascii_lowercase();
                if let Some(a) = self.state.analysis.clone() {
                    let mut count = 0usize;
                    for f in &a.functions {
                        let disp = self.state.display_func_name(f).to_string();
                        if filter.is_empty()
                            || disp.to_ascii_lowercase().contains(&filter)
                            || f.name.to_ascii_lowercase().contains(&filter)
                        {
                            self.push_console_reply(
                                format!("0x{:08X}  {} ({} B)", f.va, disp, f.size),
                                false,
                            );
                            count += 1;
                            if count >= 20 {
                                break;
                            }
                        }
                    }
                    if count == 0 {
                        self.push_console_reply("No matching functions.", false);
                    }
                } else {
                    self.push_console_reply("No binary loaded.", true);
                }
            }
            "theme" => {
                if let Some(&arg) = parts.get(1)
                    && let Some(tid) = ThemeId::from_cli(arg)
                {
                    self.set_theme(tid, cx);
                    self.push_console_reply(format!("Switched theme to {}", tid.label()), false);
                } else {
                    self.push_console_reply("Usage: theme <carbon|ida|binja>", true);
                }
            }
            "update" | "updates" => {
                let sub = parts.get(1).copied().unwrap_or("status").to_ascii_lowercase();
                match sub.as_str() {
                    "check" => {
                        if self.state.update_busy {
                            self.push_console_reply("Updater is already running.", false);
                        } else {
                            self.start_update_check(true, cx);
                            self.push_console_reply(
                                format!(
                                    "Checking GitHub Releases ({}/{})...",
                                    self.state.updater_config.repo_owner,
                                    self.state.updater_config.repo_name
                                ),
                                false,
                            );
                        }
                    }
                    "status" => {
                        let status_text = match &self.state.update_status {
                            UpdateStatus::Idle => "idle".to_string(),
                            UpdateStatus::Checking => "checking".to_string(),
                            UpdateStatus::UpToDate { current_version, .. } => {
                                format!("up-to-date (v{current_version})")
                            }
                            UpdateStatus::Available(info) => {
                                format!("available: v{} ({})", info.version, info.asset_name)
                            }
                            UpdateStatus::Downloading { info, progress } => format!(
                                "updating v{}: {} ({:.0}%)",
                                info.version,
                                progress.stage.label(),
                                progress.percent
                            ),
                            UpdateStatus::ReadyToApply { info, .. } => {
                                if self.state.update_apply_on_exit_armed {
                                    format!("v{} armed for exit", info.version)
                                } else {
                                    format!("v{} staged & ready to restart", info.version)
                                }
                            }
                            UpdateStatus::Error { message, .. } => format!("error: {message}"),
                        };
                        let current_ver = self.current_update_version();
                        self.push_console_reply(
                            format!(
                                "v{} | backend={} | status={} | auto_check={} auto_download={} prereleases={}",
                                current_ver,
                                self.state.update_backend.label(),
                                status_text,
                                self.state.updater_config.auto_check_on_startup,
                                self.state.updater_config.auto_download,
                                self.state.updater_config.allow_prereleases,
                            ),
                            false,
                        );
                    }
                    _ => {
                        self.push_console_reply("Usage: update [check|status]", true);
                    }
                }
            }
            _ => {
                self.push_console_reply(format!("Unknown command '{verb}'. Type help."), true);
            }
        }
        if self.state.bottom_tab == BottomTab::Console && !self.state.console_lines.is_empty() {
            let last_idx = self.state.console_lines.len() - 1;
            self.state
                .bottom_scroll
                .scroll_to_item(last_idx, ScrollStrategy::Bottom);
        }
        cx.notify();
    }

    fn spawn_quick_export<F>(
        &mut self,
        thread_name: &'static str,
        task_label: &'static str,
        start_msg: String,
        work: F,
        cx: &mut Context<Self>,
    ) where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.push_bg_receiver(rx, cx);
        self.set_status(start_msg, false, cx);
        if let Err(e) = spawn_guarded_thread(thread_name, move || {
            match run_guarded(task_label, work) {
                Ok(res) => {
                    let _ = tx.send(BgEvent::StatusToast(res));
                }
                Err(panic_info) => {
                    let _ = tx.send(BgEvent::WorkerPanic {
                        task: task_label.to_string(),
                        cause: panic_info.cause,
                        details: format!(
                            "Location: {}\n\n{}",
                            panic_info.location, panic_info.backtrace
                        ),
                        log_path: panic_info.log_path,
                    });
                }
            }
        }) {
            self.set_status(format!("{task_label} thread spawn failed: {e}"), true, cx);
        }
    }

    pub fn export_all_c(&mut self, cx: &mut Context<Self>) {
        if self.state.export_progress.is_some() {
            self.set_status("Export already in progress", true, cx);
            return;
        }
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.c", analysis.image.file_name);
        let picked = rfd::FileDialog::new()
            .set_title("Export Full Pseudo-C")
            .set_file_name(&default_name)
            .add_filter("C Source", &["c"])
            .save_file();
        let Some(out_path) = picked else {
            return;
        };

        let annotations = self.state.annotations.clone();
        let (tx, rx) = crossbeam_channel::unbounded::<BgEvent>();
        self.push_bg_receiver(rx, cx);
        self.state.export_progress = Some((0.0, "Exporting Pseudo-C...".to_string()));

        let tx_prog = tx.clone();
        if let Err(e) = spawn_guarded_thread("void-export-c", move || {
            let start = Instant::now();
            match run_guarded("export_all_to_c_file", || {
                export_all_to_c_file(&analysis, &annotations, &out_path, |pct, msg| {
                    let _ = tx_prog.send(BgEvent::ExportProgress(pct, msg.to_string()));
                })
            }) {
                Ok(res) => {
                    let mapped = res
                        .map(|stats| {
                            (
                                out_path.to_string_lossy().into_owned(),
                                stats.functions_exported,
                                start.elapsed().as_millis() as u64,
                            )
                        })
                        .map_err(|e| format!("{e:#}"));
                    let _ = tx.send(BgEvent::ExportFinished(mapped));
                }
                Err(panic_info) => {
                    let _ = tx.send(BgEvent::WorkerPanic {
                        task: format!("Export Pseudo-C ({})", out_path.display()),
                        cause: panic_info.cause,
                        details: format!(
                            "Location: {}\n\n{}",
                            panic_info.location, panic_info.backtrace
                        ),
                        log_path: panic_info.log_path,
                    });
                }
            }
        }) {
            self.state.export_progress = None;
            self.show_error_report(
                "Export Thread Spawn Failed",
                format!("{e}"),
                "Unable to spawn C export worker thread.".to_string(),
                None,
                cx,
            );
            return;
        }
        cx.notify();
    }

    pub fn export_header_h_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.h", analysis.image.file_name);
        let Some(out_path) = rfd::FileDialog::new()
            .set_title("Export C Header (.h)")
            .set_file_name(&default_name)
            .add_filter("C Header", &["h", "hpp"])
            .save_file()
        else {
            return;
        };
        let annotations = self.state.annotations.clone();
        self.spawn_quick_export(
            "void-export-h",
            "Export C Header",
            format!("Exporting C header to {}...", out_path.display()),
            move || {
                export_header_h(&analysis, &annotations, &out_path)
                    .map(|cnt| format!("Exported {cnt} prototypes to {}", out_path.display()))
                    .map_err(|e| format!("C header export failed: {e:#}"))
            },
            cx,
        );
    }

    pub fn export_disasm_asm(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.asm", analysis.image.file_name);
        let Some(out_path) = rfd::FileDialog::new()
            .set_title("Export Disassembly (.asm)")
            .set_file_name(&default_name)
            .add_filter("Assembly", &["asm", "s"])
            .save_file()
        else {
            return;
        };
        let annotations = self.state.annotations.clone();
        self.spawn_quick_export(
            "void-export-asm",
            "Export Disassembly",
            format!("Exporting disassembly to {}...", out_path.display()),
            move || {
                core_export_disasm_asm(&analysis, &annotations, None, &out_path)
                    .map(|cnt| format!("Exported {cnt} instructions to {}", out_path.display()))
                    .map_err(|e| format!("ASM export failed: {e:#}"))
            },
            cx,
        );
    }

    pub fn export_symbols_json(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.symbols.json", analysis.image.file_name);
        let Some(out_path) = rfd::FileDialog::new()
            .set_title("Export Symbols JSON")
            .set_file_name(&default_name)
            .add_filter("JSON", &["json"])
            .save_file()
        else {
            return;
        };
        let annotations = self.state.annotations.clone();
        self.spawn_quick_export(
            "void-export-json",
            "Export Symbols JSON",
            format!("Exporting symbols to {}...", out_path.display()),
            move || {
                core_export_symbols_json(&analysis, &annotations, &out_path)
                    .map(|cnt| format!("Exported {cnt} symbols to {}", out_path.display()))
                    .map_err(|e| format!("Symbol export failed: {e:#}"))
            },
            cx,
        );
    }

    pub fn export_ida_idc_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.idc", analysis.image.file_name);
        let Some(out_path) = rfd::FileDialog::new()
            .set_title("Export IDA Pro Script (.idc)")
            .set_file_name(&default_name)
            .add_filter("IDA Script", &["idc"])
            .save_file()
        else {
            return;
        };
        let annotations = self.state.annotations.clone();
        self.spawn_quick_export(
            "void-export-idc",
            "Export IDA Script",
            format!("Exporting IDC script to {}...", out_path.display()),
            move || {
                export_ida_idc(&analysis, &annotations, &out_path)
                    .map(|cnt| format!("Exported {cnt} entries to {}", out_path.display()))
                    .map_err(|e| format!("IDC export failed: {e:#}"))
            },
            cx,
        );
    }

    pub fn export_ghidra_py_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}_ghidra.py", analysis.image.file_name);
        let Some(out_path) = rfd::FileDialog::new()
            .set_title("Export Ghidra Python Script (.py)")
            .set_file_name(&default_name)
            .add_filter("Python Script", &["py"])
            .save_file()
        else {
            return;
        };
        let annotations = self.state.annotations.clone();
        self.spawn_quick_export(
            "void-export-ghidra",
            "Export Ghidra Script",
            format!("Exporting Ghidra script to {}...", out_path.display()),
            move || {
                export_ghidra_python(&analysis, &annotations, &out_path)
                    .map(|cnt| format!("Exported {cnt} entries to {}", out_path.display()))
                    .map_err(|e| format!("Ghidra script export failed: {e:#}"))
            },
            cx,
        );
    }

    pub fn save_project_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = &self.state.analysis else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = format!("{}.vrev", analysis.image.file_name);
        let target = if let Some(p) = &self.state.project_path {
            PathBuf::from(p)
        } else {
            let Some(p) = rfd::FileDialog::new()
                .set_title("Save Void-Reverse Project")
                .set_file_name(&default_name)
                .add_filter("Void Project", &["vrev", "voidproj"])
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

    pub fn save_project_as_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = &self.state.analysis else {
            self.set_status("Load a binary first", true, cx);
            return;
        };
        let default_name = self
            .state
            .project_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}.vrev", analysis.image.file_name));
        let Some(target) = rfd::FileDialog::new()
            .set_title("Save Void-Reverse Project As...")
            .set_file_name(&default_name)
            .add_filter("Void Project", &["vrev", "voidproj"])
            .save_file()
        else {
            return;
        };
        match save_project(&target, &self.state.annotations) {
            Ok(()) => {
                self.state.project_path = Some(target.to_string_lossy().into_owned());
                self.state.dirty_project = false;
                self.set_status(format!("Saved {}", target.display()), false, cx);
            }
            Err(e) => self.set_status(format!("Save As failed: {e}"), true, cx),
        }
    }

    pub fn load_project_dialog(&mut self, cx: &mut Context<Self>) {
        let Some(picked) = rfd::FileDialog::new()
            .set_title("Load Void-Reverse Project")
            .add_filter("Void Project", &["vrev", "voidproj"])
            .pick_file()
        else {
            return;
        };
        match load_project(&picked) {
            Ok(proj) => {
                let picked_str = picked.to_string_lossy().into_owned();
                if self.state.analysis.is_none()
                    && !proj.binary_path.is_empty()
                    && Path::new(&proj.binary_path).exists()
                {
                    let bin_path = proj.binary_path.clone();
                    self.state.pending_project_to_load = Some((picked_str, proj));
                    self.start_loading_binary(bin_path, cx);
                    return;
                }

                let mismatch_warn = self.state.analysis.as_ref().and_then(|a| {
                    if !proj.binary_path.is_empty()
                        && !proj.binary_path.eq_ignore_ascii_case(&a.image.path)
                    {
                        let p_name = Path::new(&proj.binary_path)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&proj.binary_path);
                        Some(format!(
                            "Loaded {} (project targets {p_name}, current binary is {})",
                            picked.display(),
                            a.image.file_name
                        ))
                    } else {
                        None
                    }
                });

                let had_patches = !self.state.annotations.patches.is_empty();
                self.state.undo_stack.clear();
                self.state.redo_stack.clear();
                self.state.custom_prototypes = proj.func_prototypes.clone();
                self.state.annotations = proj;
                self.state.project_path = Some(picked_str);
                self.state.dirty_project = false;
                self.state.decompile_cache.clear();
                self.state.sync_local_types_from_db();
                self.state.recompute_sidebar_filter();

                if had_patches || !self.state.annotations.patches.is_empty() {
                    self.reapply_live_patches_for_va(self.state.current_va);
                } else if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }

                if let Some(warn) = mismatch_warn {
                    self.set_status(warn, true, cx);
                } else {
                    self.set_status(format!("Loaded {}", picked.display()), false, cx);
                }
            }
            Err(e) => self.set_status(format!("Load failed: {e}"), true, cx),
        }
    }

    pub fn export_patched_binary(&mut self, cx: &mut Context<Self>) {
        let Some(analysis) = self.state.analysis.clone() else {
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
        let base_image = self
            .state
            .original_image
            .clone()
            .unwrap_or_else(|| analysis.image.clone());
        let patches = self.state.annotations.patches.clone();
        self.spawn_quick_export(
            "void-export-patched",
            "Export Patched Binary",
            format!("Writing patched binary to {}...", out_path.display()),
            move || {
                export_patched_binary(&base_image, &patches, &out_path)
                    .map(|cnt| format!("Wrote {cnt} patches to {}", out_path.display()))
                    .map_err(|e| format!("Patch export failed: {e:#}"))
            },
            cx,
        );
    }

    pub fn open_modal(&mut self, modal: ActiveModal, window: &mut Window, cx: &mut Context<Self>) {
        self.state.active_menu = ActiveMenu::None;
        let placeholder = modal_placeholder_for(
            &modal,
            self.state.analysis.as_ref().map(|a| &a.image.arch),
        );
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
            ActiveModal::Retype(va) => self.state.function_prototype(*va),
            ActiveModal::AddStruct => {
                "struct CustomCtx { uint32_t magic; uint32_t flags; void* data; };".to_string()
            }
            ActiveModal::AobScan => self.state.aob_input.value.clone(),
            _ => String::new(),
        };
        self.state.modal = modal;
        self.state.modal_selected_idx = 0;
        self.state.modal_input.placeholder = placeholder;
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
        let sel_idx = self.state.modal_selected_idx;

        if matches!(modal, ActiveModal::CommandPalette) {
            let indices = filtered_palette_indices(&val);
            if !indices.is_empty() {
                let clamped = sel_idx.min(indices.len() - 1);
                self.state.modal_selected_idx = clamped;
                let cmd_i = indices[clamped];
                let exec = palette_commands()[cmd_i].exec;
                exec(self, window, cx);
                return;
            }
            self.close_modal(window, cx);
            return;
        }

        if let ActiveModal::Xrefs(va) = modal {
            let rows = collect_modal_xrefs(self, va, &val);
            if !rows.is_empty() {
                let clamped = sel_idx.min(rows.len() - 1);
                let target = rows[clamped].target_va;
                self.close_modal(window, cx);
                self.jump_to_va(target, true, cx);
                return;
            }
            self.close_modal(window, cx);
            return;
        }

        match modal {
            ActiveModal::GoTo => {
                if self.state.analysis.is_none() {
                    self.close_modal(window, cx);
                    self.set_status("Load a binary first", true, cx);
                    return;
                }
                if let Some(va) = self.resolve_goto_query(&val) {
                    self.close_modal(window, cx);
                    self.jump_to_va(va, true, cx);
                } else {
                    self.state.modal_input.focus.focus(window);
                    self.set_status(format!("Target not found: {val}"), true, cx);
                }
            }
            ActiveModal::Rename(va) => {
                self.state.modal = ActiveModal::None;
                self.state.root_focus.focus(window);
                let prev = self.state.annotations.renames.get(&va).cloned();
                let next = (!val.is_empty()).then_some(val.clone());
                if let Some(n) = &next {
                    self.state.annotations.renames.insert(va, n.clone());
                } else {
                    self.state.annotations.renames.remove(&va);
                }
                self.state
                    .undo_stack
                    .push(UndoAction::Rename { va, prev, next });
                self.state.redo_stack.clear();
                self.state.dirty_project = true;
                self.state.decompile_cache.clear();
                self.state.recompute_sidebar_filter();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
            }
            ActiveModal::Comment(va) => {
                self.state.modal = ActiveModal::None;
                self.state.root_focus.focus(window);
                let prev = self.state.annotations.comments.get(&va).cloned();
                let next = (!val.is_empty()).then_some(val.clone());
                if let Some(n) = &next {
                    self.state.annotations.comments.insert(va, n.clone());
                } else {
                    self.state.annotations.comments.remove(&va);
                }
                self.state
                    .undo_stack
                    .push(UndoAction::Comment { va, prev, next });
                self.state.redo_stack.clear();
                self.state.dirty_project = true;
                if let Some(fva) = self.state.selected_func_va {
                    self.refresh_active_decompile(fva);
                }
            }
            ActiveModal::Retype(va) => {
                self.state.modal = ActiveModal::None;
                self.state.root_focus.focus(window);
                let prev = self.state.annotations.func_prototypes.get(&va).cloned();
                let next = (!val.is_empty()).then_some(val.clone());
                if let Some(n) = &next {
                    self.state.annotations.set_func_prototype(va, n.clone());
                    self.state.custom_prototypes.insert(va, n.clone());
                } else {
                    self.state.annotations.func_prototypes.remove(&va);
                    self.state.custom_prototypes.remove(&va);
                }
                self.state
                    .undo_stack
                    .push(UndoAction::Prototype { va, prev, next });
                self.state.redo_stack.clear();
                self.state.dirty_project = true;
                self.state.decompile_cache.clear();
                if let Some(fva) = self.state.selected_func_va {
                    self.state.build_disasm_rows_for_func(fva);
                    self.ensure_decompiled(fva);
                }
                self.set_status(
                    format!("Updated prototype @ {}", theme::format_va(va, true)),
                    false,
                    cx,
                );
            }
            ActiveModal::AddStruct => {
                match self.state.annotations.types_db.parse_and_add_c_decl(&val) {
                    Ok(names) if !names.is_empty() => {
                        self.state.modal = ActiveModal::None;
                        self.state.root_focus.focus(window);
                        let first_name = names[0].clone();
                        self.state.sync_local_types_from_db();
                        if let Some(pos) = self
                            .state
                            .local_types
                            .iter()
                            .position(|t| t.name == first_name)
                        {
                            self.state.selected_type_index = pos;
                        }
                        self.state.view_mode = ViewMode::Types;
                        self.state.dirty_project = true;
                        self.set_status(format!("Added type '{first_name}'"), false, cx);
                    }
                    Ok(_) => {
                        self.state.modal_input.focus.focus(window);
                        self.set_status(
                            "No C type declaration found (expected struct, union, enum, or typedef)",
                            true,
                            cx,
                        );
                    }
                    Err(e) => {
                        self.state.modal_input.focus.focus(window);
                        self.set_status(format!("C declaration parse error: {e:#}"), true, cx);
                    }
                }
            }
            ActiveModal::AobScan => {
                self.state.modal = ActiveModal::None;
                self.state.root_focus.focus(window);
                if !val.is_empty() {
                    self.state.search_mode = SearchMode::Aob;
                    self.state.aob_input.set_value(val.clone());
                    self.start_aob_scan(val, cx);
                }
            }
            ActiveModal::TextSearch => {
                self.state.modal = ActiveModal::None;
                self.state.root_focus.focus(window);
                if !val.is_empty() {
                    self.state.search_mode = SearchMode::Text;
                    self.state.aob_input.set_value(val.clone());
                    self.run_drawer_search(val, cx);
                }
            }
            ActiveModal::PatchBytes(va) => {
                let mut bytes = Vec::new();
                let mut valid = !val.is_empty();
                for raw_tok in val.split_whitespace() {
                    let tok = raw_tok
                        .strip_prefix("0x")
                        .or_else(|| raw_tok.strip_prefix("0X"))
                        .unwrap_or(raw_tok);
                    if !tok.is_empty()
                        && tok.len() <= 2
                        && let Ok(b) = u8::from_str_radix(tok, 16)
                    {
                        bytes.push(b);
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    self.state.modal_input.focus.focus(window);
                    self.set_status(
                        "Invalid hex byte sequence (e.g. 90 90 90 or 0x90 0xC3)",
                        true,
                        cx,
                    );
                    return;
                }
                let Some(analysis) = &self.state.analysis else {
                    self.close_modal(window, cx);
                    self.set_status("Load a binary first", true, cx);
                    return;
                };
                let Some(orig_slice) = analysis.image.read_bytes(va, bytes.len()) else {
                    self.state.modal_input.focus.focus(window);
                    self.set_status(
                        format!(
                            "Cannot patch {} byte(s) @ {}: address unmapped or out of bounds",
                            bytes.len(),
                            theme::format_va(va, true)
                        ),
                        true,
                        cx,
                    );
                    return;
                };
                let patch = BytePatch {
                    va,
                    original: orig_slice.to_vec(),
                    patched: bytes,
                    note: None,
                };
                self.state.modal = ActiveModal::None;
                self.state.root_focus.focus(window);
                self.state.annotations.push_patch(patch.clone());
                self.state
                    .undo_stack
                    .push(UndoAction::PatchAdded { patch });
                self.state.redo_stack.clear();
                self.state.dirty_project = true;
                self.state.show_bottom = true;
                self.state.bottom_tab = BottomTab::Patches;
                self.reapply_live_patches_for_va(va);
                self.set_status(
                    format!("Patched bytes @ {}", theme::format_va(va, true)),
                    false,
                    cx,
                );
            }
            ActiveModal::SigMaker(_)
            | ActiveModal::Update
            | ActiveModal::ErrorReport { .. }
            | ActiveModal::CommandPalette
            | ActiveModal::Xrefs(_)
            | ActiveModal::None => {
                self.state.modal = ActiveModal::None;
                self.state.root_focus.focus(window);
            }
        }
        cx.notify();
    }

    pub(crate) fn resolve_goto_query(&self, q: &str) -> Option<u64> {
        let trimmed = q.trim();
        if trimmed.is_empty() {
            return None;
        }
        let analysis = self.state.analysis.as_ref()?;

        // Support file offset syntax: `off:0x200` or `file:200`
        if let Some(rest) = trimmed
            .strip_prefix("off:")
            .or_else(|| trimmed.strip_prefix("file:"))
        {
            let r = rest.trim();
            let hex = r
                .strip_prefix("0x")
                .or_else(|| r.strip_prefix("0X"))
                .unwrap_or(r);
            if !hex.is_empty()
                && hex.chars().all(|c| c.is_ascii_hexdigit())
                && let Ok(off) = usize::from_str_radix(hex, 16)
            {
                return analysis.image.offset_to_va(off);
            }
            return None;
        }

        // Explicit `0x`/`0X` prefix always parses as hex virtual address
        if let Some(hex_str) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            if !hex_str.is_empty()
                && hex_str.chars().all(|c| c.is_ascii_hexdigit())
                && let Ok(va) = u64::from_str_radix(hex_str, 16)
            {
                return Some(va);
            }
            return None;
        }

        let ql = trimmed.to_ascii_lowercase();
        let demangle = self.state.demangle_names;

        // Check exact symbol matches BEFORE bare unprefixed hex so names like `add`, `dec`,
        // `bad`, `dead`, `cafe` resolve to symbols instead of bogus addresses.
        for (&va, name) in &self.state.annotations.renames {
            if name.to_ascii_lowercase() == ql {
                return Some(va);
            }
        }
        if let Some(f) = analysis.functions.iter().find(|f| {
            self.state.display_func_name(f).to_ascii_lowercase() == ql
                || f.name.to_ascii_lowercase() == ql
        }) {
            return Some(f.va);
        }
        if let Some(s) = analysis.image.exports.iter().find(|s| {
            self.state.display_symbol_name(s).to_ascii_lowercase() == ql
                || s.name.to_ascii_lowercase() == ql
        }) {
            return Some(s.va);
        }
        if let Some(s) = analysis
            .image
            .imports
            .iter()
            .chain(analysis.image.delayed_imports.iter())
            .find(|s| {
                s.display_name(demangle).to_ascii_lowercase() == ql
                    || s.name.to_ascii_lowercase() == ql
            })
        {
            return Some(s.va);
        }
        if let Some(p) = analysis
            .image
            .plt_stubs
            .iter()
            .find(|p| p.name.to_ascii_lowercase() == ql)
        {
            return Some(p.stub_va);
        }

        // Bare unprefixed hex virtual address
        if trimmed.chars().all(|c| c.is_ascii_hexdigit())
            && let Ok(va) = u64::from_str_radix(trimmed, 16)
        {
            return Some(va);
        }

        // Substring fallback across user renames, exports, functions, imports, and PLT stubs
        for (&va, name) in &self.state.annotations.renames {
            if name.to_ascii_lowercase().contains(&ql) {
                return Some(va);
            }
        }
        if let Some(s) = analysis.image.exports.iter().find(|s| {
            self.state.display_symbol_name(s).to_ascii_lowercase().contains(&ql)
                || s.name.to_ascii_lowercase().contains(&ql)
        }) {
            return Some(s.va);
        }
        if let Some(f) = analysis.functions.iter().find(|f| {
            self.state.display_func_name(f).to_ascii_lowercase().contains(&ql)
                || f.name.to_ascii_lowercase().contains(&ql)
        }) {
            return Some(f.va);
        }
        if let Some(s) = analysis
            .image
            .imports
            .iter()
            .chain(analysis.image.delayed_imports.iter())
            .find(|s| {
                s.display_name(demangle).to_ascii_lowercase().contains(&ql)
                    || s.name.to_ascii_lowercase().contains(&ql)
            })
        {
            return Some(s.va);
        }
        analysis
            .image
            .plt_stubs
            .iter()
            .find(|p| p.name.to_ascii_lowercase().contains(&ql))
            .map(|p| p.stub_va)
    }

    fn handle_key_down(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        // Dismiss open dropdown menu on Escape
        if !matches!(self.state.active_menu, ActiveMenu::None) && ev.keystroke.key == "escape" {
            self.state.active_menu = ActiveMenu::None;
            cx.notify();
            return;
        }

        // 1. Route to active modal (with Up/Down navigation for CommandPalette & Xrefs!)
        if !matches!(self.state.modal, ActiveModal::None) {
            if matches!(self.state.modal, ActiveModal::Update) {
                if ev.keystroke.key == "escape" {
                    self.close_modal(window, cx);
                }
                return;
            }
            if matches!(
                self.state.modal,
                ActiveModal::SigMaker(_) | ActiveModal::ErrorReport { .. }
            ) {
                if ev.keystroke.key == "escape" || ev.keystroke.key == "enter" {
                    self.close_modal(window, cx);
                }
                return;
            }
            if matches!(
                self.state.modal,
                ActiveModal::CommandPalette | ActiveModal::Xrefs(_)
            ) {
                match ev.keystroke.key.as_str() {
                    "up" => {
                        self.state.modal_selected_idx =
                            self.state.modal_selected_idx.saturating_sub(1);
                        cx.notify();
                        return;
                    }
                    "down" => {
                        let q = self.state.modal_input.value.trim();
                        let len = match &self.state.modal {
                            ActiveModal::CommandPalette => filtered_palette_indices(q).len(),
                            ActiveModal::Xrefs(va) => collect_modal_xrefs(self, *va, q).len(),
                            _ => 0,
                        };
                        if len > 0 {
                            self.state.modal_selected_idx = self
                                .state
                                .modal_selected_idx
                                .saturating_add(1)
                                .min(len - 1);
                        } else {
                            self.state.modal_selected_idx = 0;
                        }
                        cx.notify();
                        return;
                    }
                    _ => {}
                }
            }
            match self.state.modal_input.handle_key_down(ev, cx) {
                TextInputOutcome::Submit => self.submit_modal(window, cx),
                TextInputOutcome::Cancel => self.close_modal(window, cx),
                TextInputOutcome::Changed => {
                    self.state.modal_selected_idx = 0;
                    cx.notify();
                }
                TextInputOutcome::Ignored => cx.notify(),
            }
            return;
        }

        // 2. Route to focused inline text inputs
        let is_global_ctrl = ev.keystroke.modifiers.control
            && matches!(
                ev.keystroke.key.as_str(),
                "o" | "O" | "s" | "S" | "p" | "P" | "k" | "K"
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

        if !is_global_ctrl && self.state.types_filter.focus.is_focused(window) {
            match self.state.types_filter.handle_key_down(ev, cx) {
                TextInputOutcome::Cancel => {
                    self.state.root_focus.focus(window);
                    cx.notify();
                }
                _ => cx.notify(),
            }
            return;
        }

        if !is_global_ctrl && self.state.aob_input.focus.is_focused(window) {
            match self.state.aob_input.handle_key_down(ev, cx) {
                TextInputOutcome::Submit => {
                    let q = self.state.aob_input.value.clone();
                    if !q.trim().is_empty() {
                        self.run_drawer_search(q, cx);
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

        if !is_global_ctrl && self.state.console_input.focus.is_focused(window) {
            match self.state.console_input.handle_key_down(ev, cx) {
                TextInputOutcome::Submit => {
                    let cmd = self.state.console_input.value.clone();
                    self.state.console_input.clear();
                    self.execute_console_command(&cmd, cx);
                }
                TextInputOutcome::Cancel => {
                    self.state.root_focus.focus(window);
                    cx.notify();
                }
                TextInputOutcome::Changed | TextInputOutcome::Ignored => cx.notify(),
            }
            return;
        }

        // 3. Global IDA Pro / Ghidra IDE hotkeys & view navigation
        let ks = &ev.keystroke;
        let key = ks.key.as_str();
        let has_binary = self.state.analysis.is_some();

        if ks.modifiers.control {
            match key {
                "o" | "O" => self.open_binary_dialog(cx),
                "s" | "S" => {
                    if ks.modifiers.shift {
                        self.save_project_as_dialog(cx);
                    } else {
                        self.save_project_dialog(cx);
                    }
                }
                "p" | "P" | "k" | "K" => {
                    self.open_modal(ActiveModal::CommandPalette, window, cx)
                }
                "c" | "C" => self.copy_active_view_selection(cx),
                "e" | "E" => {
                    if ks.modifiers.shift {
                        self.export_all_c(cx);
                    } else if let Some(analysis) = &self.state.analysis {
                        let target_va = if self.state.view_mode == ViewMode::Hex {
                            self.state
                                .hex_selected_offset
                                .and_then(|off| analysis.image.offset_to_va(off))
                                .or_else(|| {
                                    analysis
                                        .image
                                        .va_to_offset(self.state.current_va)
                                        .map(|_| self.state.current_va)
                                })
                        } else if analysis.image.va_to_offset(self.state.current_va).is_some() {
                            Some(self.state.current_va)
                        } else {
                            None
                        };
                        if let Some(va) = target_va {
                            self.open_modal(ActiveModal::PatchBytes(va), window, cx);
                        } else {
                            self.set_status("Selected offset/address is unmapped", true, cx);
                        }
                    }
                }
                "z" | "Z" => self.undo(cx),
                "y" | "Y" => self.redo(cx),
                "f" | "F" => {
                    if ks.modifiers.shift {
                        if has_binary {
                            self.open_modal(ActiveModal::AobScan, window, cx);
                        }
                    } else if has_binary {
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
                "b" | "B" if has_binary => self.open_modal(ActiveModal::AobScan, window, cx),
                "t" | "T" if has_binary => self.open_modal(ActiveModal::TextSearch, window, cx),
                _ => {}
            }
            return;
        }

        // View-scoped keyboard navigation & CFG viewport controls
        match self.state.view_mode {
            ViewMode::Disasm | ViewMode::Split => match key {
                "up" => {
                    self.step_disasm_selection(-1, cx);
                    return;
                }
                "down" => {
                    self.step_disasm_selection(1, cx);
                    return;
                }
                "pageup" => {
                    self.step_disasm_selection(-20, cx);
                    return;
                }
                "pagedown" => {
                    self.step_disasm_selection(20, cx);
                    return;
                }
                "enter" => {
                    let target = self.state.disasm_rows.iter().find_map(|r| match r {
                        DisasmRow::Insn { va, insn, .. } if *va == self.state.current_va => {
                            insn.branch_target
                        }
                        _ => None,
                    });
                    if let Some(tva) = target {
                        self.jump_to_va(tva, true, cx);
                    }
                    return;
                }
                _ => {}
            },
            ViewMode::Decompile => match key {
                "up" => {
                    self.step_decompile_selection(-1, cx);
                    return;
                }
                "down" => {
                    self.step_decompile_selection(1, cx);
                    return;
                }
                "pageup" => {
                    self.step_decompile_selection(-20, cx);
                    return;
                }
                "pagedown" => {
                    self.step_decompile_selection(20, cx);
                    return;
                }
                _ => {}
            },
            ViewMode::Graph => match key {
                "+" | "=" => {
                    self.state.graph_zoom = (self.state.graph_zoom * 1.15).clamp(0.20, 2.40);
                    cx.notify();
                    return;
                }
                "-" | "_" => {
                    self.state.graph_zoom = (self.state.graph_zoom / 1.15).clamp(0.20, 2.40);
                    cx.notify();
                    return;
                }
                "0" => {
                    let (cw, _) = self.center_viewport_size(window);
                    self.state.graph_zoom = 1.0;
                    if let Some(gl) = &self.state.graph_layout {
                        self.state.graph_pan_x = center_graph_pan_x(gl, 1.0, cw);
                    }
                    self.state.graph_pan_y = 20.0;
                    cx.notify();
                    return;
                }
                "f" | "F" => {
                    let (cw, ch) = self.center_viewport_size(window);
                    if let Some(gl) = &self.state.graph_layout {
                        let fit = ((cw - 48.0).max(160.0) / gl.total_width.max(1.0))
                            .min((ch - 48.0).max(160.0) / gl.total_height.max(1.0))
                            .clamp(0.20, 2.40);
                        self.state.graph_zoom = fit;
                        self.state.graph_pan_x = center_graph_pan_x(gl, fit, cw);
                        self.state.graph_pan_y = 20.0;
                        cx.notify();
                    }
                    return;
                }
                _ => {}
            },
            ViewMode::Hex => match key {
                "left" => {
                    self.step_hex_selection(-1, cx);
                    return;
                }
                "right" => {
                    self.step_hex_selection(1, cx);
                    return;
                }
                "up" => {
                    self.step_hex_selection(-16, cx);
                    return;
                }
                "down" => {
                    self.step_hex_selection(16, cx);
                    return;
                }
                "pageup" => {
                    self.step_hex_selection(-256, cx);
                    return;
                }
                "pagedown" => {
                    self.step_hex_selection(256, cx);
                    return;
                }
                _ => {}
            },
            ViewMode::Types => match key {
                "up" => {
                    self.step_types_selection(-1, cx);
                    return;
                }
                "down" => {
                    self.step_types_selection(1, cx);
                    return;
                }
                _ => {}
            },
            ViewMode::Overview | ViewMode::CallGraph => {}
        }

        match key {
            "g" | "G" if has_binary => self.open_modal(ActiveModal::GoTo, window, cx),
            "x" | "X" if has_binary => {
                self.open_modal(ActiveModal::Xrefs(self.state.current_va), window, cx);
            }
            "n" | "N" if has_binary => {
                let target = self.state.selected_func_va.unwrap_or(self.state.current_va);
                self.open_modal(ActiveModal::Rename(target), window, cx);
            }
            "y" | "Y" if has_binary => {
                let target = self.state.selected_func_va.unwrap_or(self.state.current_va);
                self.open_modal(ActiveModal::Retype(target), window, cx);
            }
            ";" if has_binary => {
                self.open_modal(ActiveModal::Comment(self.state.current_va), window, cx);
            }
            "b" | "B" if has_binary => self.toggle_bookmark(self.state.current_va, cx),
            "tab" => {
                self.state.view_mode = match self.state.view_mode {
                    ViewMode::Disasm => ViewMode::Decompile,
                    ViewMode::Decompile => ViewMode::Disasm,
                    _ => ViewMode::Decompile,
                };
                if has_binary {
                    self.sync_decompile_highlight_for_va(self.state.current_va);
                }
                cx.notify();
            }
            "space" => {
                self.state.view_mode = match self.state.view_mode {
                    ViewMode::Graph => ViewMode::Disasm,
                    _ => ViewMode::Graph,
                };
                cx.notify();
            }
            "escape" => self.nav_back(cx),
            _ => {}
        }
    }

    fn step_disasm_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        let insn_positions: Vec<(usize, u64)> = self
            .state
            .disasm_rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| match r {
                DisasmRow::Insn { va, .. } => Some((i, *va)),
                _ => None,
            })
            .collect();
        if insn_positions.is_empty() {
            return;
        }
        let cur_pos = insn_positions
            .iter()
            .position(|&(_, va)| va == self.state.current_va)
            .unwrap_or(0);
        let next_pos = (cur_pos as isize + delta)
            .clamp(0, (insn_positions.len() - 1) as isize) as usize;
        let (row_idx, next_va) = insn_positions[next_pos];
        self.state.current_va = next_va;
        self.state.synced_vas.clear();
        self.state.synced_vas.insert(next_va);
        if let Some(analysis) = &self.state.analysis
            && let Some(off) = analysis.image.va_to_offset(next_va)
        {
            self.state.hex_selected_offset = Some(off);
        }
        self.state
            .disasm_scroll
            .scroll_to_item(row_idx, ScrollStrategy::Center);
        if self.state.sync_views {
            self.sync_decompile_highlight_for_va(next_va);
        }
        cx.notify();
    }

    fn step_decompile_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        let Some(df) = self.state.active_decompiled.clone() else {
            return;
        };
        if df.lines.is_empty() {
            return;
        }
        let cur = self
            .state
            .highlighted_decompile_line
            .unwrap_or(0)
            .min(df.lines.len() - 1);
        let next = (cur as isize + delta).clamp(0, (df.lines.len() - 1) as isize) as usize;
        self.state.highlighted_decompile_line = Some(next);
        self.state
            .decompile_scroll
            .scroll_to_item(next, ScrollStrategy::Center);
        if let Some(sva) = df.lines[next].source_va {
            self.state.current_va = sva;
            self.state.synced_vas.clear();
            self.state.synced_vas.insert(sva);
            for &extra in df.vas_for_line(next) {
                self.state.synced_vas.insert(extra);
            }
            if let Some(analysis) = &self.state.analysis
                && let Some(off) = analysis.image.va_to_offset(sva)
            {
                self.state.hex_selected_offset = Some(off);
            }
        }
        cx.notify();
    }

    fn step_hex_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        let Some(analysis) = &self.state.analysis else {
            return;
        };
        let len = analysis.image.data.len();
        if len == 0 {
            return;
        }
        let cur = self.state.hex_selected_offset.unwrap_or(0).min(len - 1);
        let next = (cur as isize + delta).clamp(0, (len - 1) as isize) as usize;
        self.state.hex_selected_offset = Some(next);
        self.state
            .hex_scroll
            .scroll_to_item(next / 16, ScrollStrategy::Center);
        if let Some(va) = analysis.image.offset_to_va(next) {
            self.state.current_va = va;
            self.state.synced_vas.clear();
            self.state.synced_vas.insert(va);
        }
        cx.notify();
    }

    fn step_types_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        let q = self.state.types_filter.value.trim().to_ascii_lowercase();
        let visible: Vec<usize> = self
            .state
            .local_types
            .iter()
            .enumerate()
            .filter_map(|(i, ty)| {
                if q.is_empty()
                    || ty.name.to_ascii_lowercase().contains(&q)
                    || ty.kind.to_ascii_lowercase().contains(&q)
                    || ty
                        .fields
                        .iter()
                        .any(|f| f.name.to_ascii_lowercase().contains(&q))
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();
        if visible.is_empty() {
            return;
        }
        let cur_pos = visible
            .iter()
            .position(|&idx| idx == self.state.selected_type_index)
            .unwrap_or(0);
        let next_pos =
            (cur_pos as isize + delta).clamp(0, (visible.len() - 1) as isize) as usize;
        self.state.selected_type_index = visible[next_pos];
        cx.notify();
    }

    fn copy_active_view_selection(&mut self, cx: &mut Context<Self>) {
        match self.state.view_mode {
            ViewMode::Decompile => {
                let text = self.state.active_decompiled.as_ref().and_then(|df| {
                    let idx = self
                        .state
                        .highlighted_decompile_line
                        .or_else(|| self.resolve_decompile_line_idx(self.state.current_va))?;
                    df.lines.get(idx).map(|l| l.plain.clone())
                });
                if let Some(line) = text {
                    cx.write_to_clipboard(ClipboardItem::new_string(line));
                    self.set_status("Copied C line to clipboard", false, cx);
                }
            }
            ViewMode::Disasm | ViewMode::Split => {
                let va = self.state.current_va;
                let text = self.state.disasm_rows.iter().find_map(|r| match r {
                    DisasmRow::Insn { va: rva, insn, .. } if *rva == va => {
                        let body = if insn.operands.trim().is_empty() {
                            insn.mnemonic.clone()
                        } else {
                            format!("{} {}", insn.mnemonic, insn.operands)
                        };
                        Some(format!("{}: {body}", theme::format_va(*rva, true)))
                    }
                    _ => None,
                });
                if let Some(line) = text {
                    cx.write_to_clipboard(ClipboardItem::new_string(line));
                    self.set_status(
                        format!("Copied instruction @ {}", theme::format_va(va, true)),
                        false,
                        cx,
                    );
                } else if let Some(line) = self.state.active_decompiled.as_ref().and_then(|df| {
                    self.state
                        .highlighted_decompile_line
                        .and_then(|i| df.lines.get(i))
                        .map(|l| l.plain.clone())
                }) {
                    cx.write_to_clipboard(ClipboardItem::new_string(line));
                    self.set_status("Copied C line to clipboard", false, cx);
                }
            }
            ViewMode::Hex => {
                let Some(analysis) = &self.state.analysis else {
                    return;
                };
                let Some(off) = self.state.hex_selected_offset else {
                    return;
                };
                let data = &analysis.image.data;
                if off >= data.len() {
                    return;
                }
                let row_start = (off / 16) * 16;
                let row_end = (row_start + 16).min(data.len());
                let row_hex: Vec<String> = data[row_start..row_end]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect();
                let payload = row_hex.join(" ");
                cx.write_to_clipboard(ClipboardItem::new_string(payload));
                self.set_status(
                    format!(
                        "Copied {} hex byte(s) @ off 0x{row_start:08X} (sel 0x{:02X})",
                        row_end - row_start,
                        data[off]
                    ),
                    false,
                    cx,
                );
            }
            _ => {}
        }
    }

    /// Computes proportionally clamped `(sidebar_width, inspector_width)` for `vw` so the
    /// center workspace always retains at least 52% of viewport width (including at 960x600)
    /// without mutating the user's persisted pane widths.
    fn effective_pane_widths(&self, vw: f32) -> (f32, f32) {
        if self.state.analysis.is_none() {
            return (0.0, 0.0);
        }
        let show_sb = self.state.show_sidebar;
        let show_insp = self.state.show_inspector;
        let raw_sb = if show_sb {
            self.state.sidebar_width.clamp(200.0, 520.0)
        } else {
            0.0
        };
        let raw_insp = if show_insp {
            self.state.inspector_width.clamp(220.0, 520.0)
        } else {
            0.0
        };
        if vw <= 120.0 {
            return (raw_sb, raw_insp);
        }
        let single_cap_sb = (vw * 0.34).clamp(200.0, 520.0);
        let single_cap_insp = (vw * 0.34).clamp(220.0, 520.0);
        let mut sb = if show_sb {
            raw_sb.min(single_cap_sb)
        } else {
            0.0
        };
        let mut insp = if show_insp {
            raw_insp.min(single_cap_insp)
        } else {
            0.0
        };
        if show_sb && show_insp {
            // Reserve 10px for two 5px vertical splitters so center stays >= 52%
            let budget = (vw * 0.48 - 10.0).max(0.0);
            let total = sb + insp;
            if total > budget && total > 0.0 {
                let scale = budget / total;
                sb = (sb * scale).clamp(200.0, 520.0);
                insp = (insp * scale).clamp(220.0, 520.0);
                if sb + insp > budget {
                    let excess = sb + insp - budget;
                    let sb_room = (sb - 200.0).max(0.0);
                    let cut_sb = excess.min(sb_room);
                    sb -= cut_sb;
                    let rem = excess - cut_sb;
                    insp = (insp - rem).max(220.0);
                }
            }
        }
        (sb, insp)
    }

    fn center_viewport_size(&self, window: &Window) -> (f32, f32) {
        let vw: f32 = window.viewport_size().width.into();
        let vh: f32 = window.viewport_size().height.into();
        let (sb_w, insp_w) = self.effective_pane_widths(vw);
        let split_px = (if sb_w > 0.0 { 5.0 } else { 0.0 })
            + (if insp_w > 0.0 { 5.0 } else { 0.0 });
        let chrome_h = 34.0
            + 30.0
            + 23.0
            + if self.state.analysis.is_some() && self.state.show_nav_band {
                16.0
            } else {
                0.0
            }
            + if self.state.show_bottom {
                self.state.drawer_height + 5.0
            } else {
                0.0
            };
        ((vw - sb_w - insp_w - split_px).max(320.0), (vh - chrome_h).max(200.0))
    }

    fn handle_splitter_move(&mut self, ev: &MouseMoveEvent, window: &Window, cx: &mut Context<Self>) {
        if self.state.drag_splitter == DragSplitter::None {
            return;
        }
        let mx: f32 = ev.position.x.into();
        let my: f32 = ev.position.y.into();
        match self.state.drag_splitter {
            DragSplitter::Sidebar => {
                let delta = mx - self.state.drag_origin_px;
                self.state.sidebar_width = (self.state.drag_initial_val + delta).clamp(200.0, 520.0);
                cx.notify();
            }
            DragSplitter::Inspector => {
                let delta = self.state.drag_origin_px - mx;
                self.state.inspector_width =
                    (self.state.drag_initial_val + delta).clamp(220.0, 520.0);
                cx.notify();
            }
            DragSplitter::BottomDrawer => {
                let delta = self.state.drag_origin_px - my;
                self.state.drawer_height = (self.state.drag_initial_val + delta).clamp(120.0, 440.0);
                cx.notify();
            }
            DragSplitter::SplitCenter => {
                let (center_w, _) = self.center_viewport_size(window);
                let delta_ratio = (mx - self.state.drag_origin_px) / center_w.max(320.0);
                self.state.split_ratio =
                    (self.state.drag_initial_val + delta_ratio).clamp(0.25, 0.75);
                cx.notify();
            }
            DragSplitter::None => {}
        }
    }

    fn handle_splitter_up(&mut self, _ev: &MouseUpEvent, cx: &mut Context<Self>) {
        if self.state.drag_splitter != DragSplitter::None {
            self.state.drag_splitter = DragSplitter::None;
            cx.notify();
        }
    }
}

impl Render for VoidWorkspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        theme::set_active_theme(self.state.theme);
        let t = theme::p();
        let has_binary = self.state.analysis.is_some();
        let show_nav = has_binary && self.state.show_nav_band;
        let show_sb = has_binary && self.state.show_sidebar;
        let show_insp = has_binary && self.state.show_inspector;

        // Render side panels with proportionally clamped effective widths (keeping >= 52%
        // center workspace at narrow viewports) while preserving persisted user widths.
        let vw: f32 = window.viewport_size().width.into();
        let (eff_sb, eff_insp) = self.effective_pane_widths(vw);
        let sidebar_el = show_sb.then(|| {
            let saved = self.state.sidebar_width;
            self.state.sidebar_width = eff_sb;
            let el = render_sidebar(self, window, cx).into_any_element();
            self.state.sidebar_width = saved;
            el
        });
        let inspector_el = show_insp.then(|| {
            let saved = self.state.inspector_width;
            self.state.inspector_width = eff_insp;
            let el = render_inspector(self, window, cx).into_any_element();
            self.state.inspector_width = saved;
            el
        });

        let mut root = div()
            .id("void-root")
            .track_focus(&self.state.root_focus)
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .flex()
            .flex_col()
            .bg(c(t.bg_base))
            .text_color(c(t.text_primary))
            .font_family(theme::FONT_UI)
            .on_key_down(cx.listener(|this, ev, window, cx| {
                this.handle_key_down(ev, window, cx);
            }))
            .on_mouse_move(cx.listener(|this, ev, window, cx| {
                this.handle_splitter_move(ev, window, cx);
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, ev, _w, cx| {
                    this.handle_splitter_up(ev, cx);
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, ev, _w, cx| {
                    this.handle_splitter_up(ev, cx);
                }),
            )
            // Compact borderless workstation toolbar (30px)
            .child(self.render_toolbar(cx))
            // IDA-style Interactive Binary Navigation Band (collapsed on empty welcome canvas)
            .when(show_nav, |d| d.child(render_nav_band(self, cx)))
            // Main 3-column workbench with crisp 1px splitters inside 5px drag zones
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .when_some(sidebar_el, |d, sb| {
                        d.child(sb).child(self.render_v_splitter(
                            "split-sidebar",
                            DragSplitter::Sidebar,
                            cx,
                        ))
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .min_h_0()
                            .flex()
                            .flex_col()
                            .child(self.render_center_workspace(window, cx))
                            .when(self.state.show_bottom, |d| {
                                d.child(self.render_h_splitter("split-drawer", cx))
                                    .child(render_bottom_drawer(self, window, cx))
                            }),
                    )
                    .when_some(inspector_el, |d, insp| {
                        d.child(self.render_v_splitter(
                            "split-inspector",
                            DragSplitter::Inspector,
                            cx,
                        ))
                        .child(insp)
                    }),
            )
            .child(self.render_status_bar(cx));

        // Active menu dropdown overlay (anchored directly under menu bar)
        if let Some(menu_overlay) = render_menu_dropdown_overlay(self, cx) {
            root = root.child(menu_overlay);
        }

        // Active modal overlay (GoTo, XREFs, Command Palette, Rename, Retype, Patch, SigMaker)
        if let Some(modal) = render_modal_overlay(self, window, cx) {
            root = root.child(modal);
        }

        div()
            .id("void-shell")
            .size_full()
            .flex()
            .flex_col()
            .bg(c(t.bg_base))
            .child(render_titlebar(self, window, cx))
            .child(root)
    }
}

impl VoidWorkspace {
    fn render_v_splitter(
        &self,
        id: &'static str,
        target: DragSplitter,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let t = theme::p();
        let active = self.state.drag_splitter == target;
        div()
            .id(id)
            .w(px(5.0))
            .flex_shrink_0()
            .h_full()
            .flex()
            .justify_center()
            .bg(if active {
                ca(t.accent, 0x26)
            } else {
                ca(t.bg_base, 0)
            })
            .cursor_col_resize()
            .hover(|s| s.bg(ca(t.accent, 0x22)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                    let vw: f32 = window.viewport_size().width.into();
                    let (eff_sb, eff_insp) = this.effective_pane_widths(vw);
                    this.state.drag_splitter = target;
                    this.state.drag_origin_px = ev.position.x.into();
                    this.state.drag_initial_val = match target {
                        DragSplitter::Sidebar => eff_sb.max(200.0),
                        DragSplitter::Inspector => eff_insp.max(220.0),
                        DragSplitter::SplitCenter => this.state.split_ratio,
                        _ => 0.0,
                    };
                    cx.notify();
                }),
            )
            .child(div().w(px(1.0)).h_full().bg(if active {
                c(t.accent)
            } else {
                c(t.border_subtle)
            }))
    }

    fn render_h_splitter(&self, id: &'static str, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme::p();
        let active = self.state.drag_splitter == DragSplitter::BottomDrawer;
        div()
            .id(id)
            .h(px(5.0))
            .flex_shrink_0()
            .w_full()
            .flex()
            .flex_col()
            .justify_center()
            .bg(if active {
                ca(t.accent, 0x26)
            } else {
                ca(t.bg_base, 0)
            })
            .cursor_row_resize()
            .hover(|s| s.bg(ca(t.accent, 0x22)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, ev: &MouseDownEvent, _w, cx| {
                    this.state.drag_splitter = DragSplitter::BottomDrawer;
                    this.state.drag_origin_px = ev.position.y.into();
                    this.state.drag_initial_val = this.state.drawer_height;
                    cx.notify();
                }),
            )
            .child(div().h(px(1.0)).w_full().bg(if active {
                c(t.accent)
            } else {
                c(t.border_subtle)
            }))
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme::p();
        let has_binary = self.state.analysis.is_some();
        let can_back = has_binary && !self.state.nav_back.is_empty();
        let can_fwd = has_binary && !self.state.nav_forward.is_empty();

        div()
            .h(px(30.0))
            .flex_shrink_0()
            .w_full()
            .px(px(8.0))
            .bg(c(t.bg_surface))
            .border_b_1()
            .border_color(c(t.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .overflow_hidden()
            // Left: history + Open + GoTo + XREFs + Search
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(2.0))
                    .child(tb_btn(
                        "tb-back",
                        "<",
                        false,
                        can_back,
                        cx.listener(|this, _ev, _w, cx| this.nav_back(cx)),
                    ))
                    .child(tb_btn(
                        "tb-fwd",
                        ">",
                        false,
                        can_fwd,
                        cx.listener(|this, _ev, _w, cx| this.nav_forward(cx)),
                    ))
                    .child(
                        div()
                            .w(px(1.0))
                            .h(px(14.0))
                            .mx(px(4.0))
                            .bg(c(t.border_subtle)),
                    )
                    .child(tb_btn(
                        "tb-open",
                        "Open",
                        false,
                        true,
                        cx.listener(|this, _ev, _w, cx| this.open_binary_dialog(cx)),
                    ))
                    .child(tb_btn(
                        "tb-goto",
                        "GoTo",
                        false,
                        has_binary,
                        cx.listener(|this, _ev, w, cx| this.open_modal(ActiveModal::GoTo, w, cx)),
                    ))
                    .child(tb_btn(
                        "tb-xrefs",
                        "XREFs",
                        false,
                        has_binary,
                        cx.listener(|this, _ev, w, cx| {
                            if this.state.analysis.is_some() {
                                this.open_modal(ActiveModal::Xrefs(this.state.current_va), w, cx);
                            }
                        }),
                    ))
                    .child(tb_btn(
                        "tb-search",
                        "Search",
                        false,
                        has_binary,
                        cx.listener(|this, _ev, w, cx| this.open_modal(ActiveModal::AobScan, w, cx)),
                    )),
            )
            // Center: flush underline view tabs
            .child(
                div()
                    .flex_shrink_0()
                    .h_full()
                    .flex()
                    .items_center()
                    .gap(px(1.0))
                    .children(ViewMode::ALL.iter().enumerate().map(|(i, &vm)| {
                        let active = self.state.view_mode == vm;
                        div()
                            .id(("vm-tab", i))
                            .h_full()
                            .px(px(9.0))
                            .flex()
                            .items_center()
                            .bg(if active {
                                c(t.bg_base)
                            } else {
                                ca(t.bg_surface, 0)
                            })
                            .border_b_2()
                            .border_color(if active {
                                c(t.accent)
                            } else {
                                ca(t.border, 0)
                            })
                            .font_family(theme::FONT_UI)
                            .font_weight(if active {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_size(px(11.0))
                            .text_color(if active {
                                c(t.text_primary)
                            } else {
                                c(t.text_secondary)
                            })
                            .cursor_pointer()
                            .when(!active, |d| {
                                d.hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                            })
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
            // Right: Save + Pane dock toggles
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(2.0))
                    .child(tb_btn(
                        "tb-save",
                        if self.state.dirty_project {
                            "Save*"
                        } else {
                            "Save"
                        },
                        has_binary && self.state.dirty_project,
                        has_binary,
                        cx.listener(|this, _ev, _w, cx| this.save_project_dialog(cx)),
                    ))
                    .child(
                        div()
                            .w(px(1.0))
                            .h(px(14.0))
                            .mx(px(4.0))
                            .bg(c(t.border_subtle)),
                    )
                    .child(tb_btn(
                        "tb-nav",
                        "Nav",
                        has_binary && self.state.show_sidebar,
                        has_binary,
                        cx.listener(|this, _ev, _w, cx| {
                            this.state.show_sidebar = !this.state.show_sidebar;
                            cx.notify();
                        }),
                    ))
                    .child(tb_btn(
                        "tb-insp",
                        "Insp",
                        has_binary && self.state.show_inspector,
                        has_binary,
                        cx.listener(|this, _ev, _w, cx| {
                            this.state.show_inspector = !this.state.show_inspector;
                            cx.notify();
                        }),
                    ))
                    .child(tb_btn(
                        "tb-drawer",
                        "Drawer",
                        self.state.show_bottom,
                        true,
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
        let t = theme::p();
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
                .bg(c(t.bg_base))
                .child(
                    div()
                        .w(px(440.0))
                        .p(px(18.0))
                        .bg(c(t.bg_panel))
                        .border_1()
                        .border_color(c(t.border))
                        .rounded(px(theme::RADIUS_MODAL))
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
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(12.5))
                                        .text_color(c(t.text_primary))
                                        .child("Analyzing Binary"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.0))
                                        .text_color(c(t.accent))
                                        .child(format!("{:.0}%", pct * 100.0)),
                                ),
                        )
                        .child(
                            div()
                                .w_full()
                                .h(px(4.0))
                                .rounded(px(theme::RADIUS_BADGE))
                                .bg(c(t.bg_base))
                                .child(
                                    div()
                                        .h_full()
                                        .w(relative(pct))
                                        .rounded(px(theme::RADIUS_BADGE))
                                        .bg(c(t.accent)),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(c(t.text_secondary))
                                .child(msg),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_muted))
                                .child(stats),
                        ),
                )
                .into_any_element();
        }

        match self.state.view_mode {
            ViewMode::Overview => render_overview_view(self, window, cx).into_any_element(),
            ViewMode::Split => {
                let (center_w_raw, _) = self.center_viewport_size(window);
                let center_w = (center_w_raw - 5.0).max(320.0);
                let max_left = (center_w - 160.0).max(160.0);
                let left_w = (center_w * self.state.split_ratio.clamp(0.25, 0.75))
                    .clamp(160.0, max_left);

                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .child(
                        div()
                            .w(px(left_w))
                            .flex_shrink_0()
                            .min_w_0()
                            .h_full()
                            .flex()
                            .child(render_disasm_view(self, window, cx)),
                    )
                    .child(self.render_v_splitter(
                        "split-center-div",
                        DragSplitter::SplitCenter,
                        cx,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .flex()
                            .child(render_decompile_view(self, window, cx)),
                    )
                    .into_any_element()
            }
            ViewMode::Disasm => render_disasm_view(self, window, cx).into_any_element(),
            ViewMode::Decompile => render_decompile_view(self, window, cx).into_any_element(),
            ViewMode::Graph => render_graph_view(self, window, cx).into_any_element(),
            ViewMode::CallGraph => render_callgraph_view(self, window, cx).into_any_element(),
            ViewMode::Hex => render_hex_view(self, window, cx).into_any_element(),
            ViewMode::Types => render_types_view(self, window, cx).into_any_element(),
        }
    }

    fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme::p();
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

        let status_msg = if let Some((pct, msg)) = &self.state.export_progress {
            (format!("{msg} ({:.0}%)", (pct * 100.0).clamp(0.0, 100.0)), false)
        } else {
            self.state
                .status_banner
                .as_ref()
                .map(|(m, err)| (m.clone(), *err))
                .unwrap_or_else(|| {
                    (
                        "G:GoTo  X:XREFs  N:Rename  Y:Type  Tab:C/ASM  Space:CFG  Ctrl+P:Commands"
                            .to_string(),
                        false,
                    )
                })
        };

        div()
            .h(px(23.0))
            .flex_shrink_0()
            .w_full()
            .px(px(10.0))
            .bg(c(t.bg_surface))
            .border_t_1()
            .border_color(c(t.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .font_family(theme::FONT_MONO)
            .text_size(px(10.0))
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(div().text_color(c(t.accent)).child(if self.state.analysis.is_some() {
                        format!("VA {}", theme::format_va(va, true))
                    } else {
                        "VA -".to_string()
                    }))
                    .child(
                        div()
                            .text_color(c(t.text_muted))
                            .child(format!("OFF {off_str}")),
                    )
                    .child(div().text_color(c(t.syn_string)).child(sec_str))
                    .child(div().text_color(c(t.text_secondary)).child(arch_str))
                    .child(
                        div()
                            .id("sb-theme-cycle")
                            .px(px(6.0))
                            .py(px(1.0))
                            .rounded(px(theme::RADIUS_CONTROL))
                            .bg(c(t.bg_elevated))
                            .font_family(theme::FONT_UI)
                            .text_size(px(9.5))
                            .text_color(c(t.text_secondary))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| {
                                    let all = ThemeId::ALL;
                                    let cur = all
                                        .iter()
                                        .position(|&id| id == this.state.theme)
                                        .unwrap_or(0);
                                    let next = all[(cur + 1) % all.len()];
                                    this.set_theme(next, cx);
                                }),
                            )
                            .child(self.state.theme.label()),
                    )
                    .child({
                        let current_ver = self.current_update_version();
                        let (ver_label, ver_fg) = match &self.state.update_status {
                            UpdateStatus::ReadyToApply { info, .. } => (
                                format!("v{current_ver} -> v{}", info.version),
                                t.status_ok,
                            ),
                            UpdateStatus::Available(info) => (
                                format!("v{current_ver} -> v{}", info.version),
                                t.accent,
                            ),
                            UpdateStatus::Downloading { progress, .. } => (
                                format!("v{current_ver} ({:.0}%)", progress.percent.clamp(0.0, 100.0)),
                                t.accent,
                            ),
                            _ => (format!("v{current_ver}"), t.text_muted),
                        };
                        div()
                            .id("sb-app-version")
                            .px(px(6.0))
                            .py(px(1.0))
                            .rounded(px(theme::RADIUS_CONTROL))
                            .bg(c(t.bg_elevated))
                            .text_size(px(9.5))
                            .text_color(c(ver_fg))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, window, cx| {
                                    this.open_modal(ActiveModal::Update, window, cx);
                                }),
                            )
                            .child(ver_label)
                    }),
            )
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .text_color(if status_msg.1 {
                        c(t.status_err)
                    } else {
                        c(t.text_secondary)
                    })
                    .child(status_msg.0),
            )
    }
}

fn tb_btn(
    id: &'static str,
    label: &'static str,
    active: bool,
    enabled: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    div()
        .id(id)
        .flex_shrink_0()
        .h(px(22.0))
        .px(px(7.0))
        .rounded(px(theme::RADIUS_CONTROL))
        .flex()
        .items_center()
        .justify_center()
        .bg(if enabled && active {
            ca(t.accent, 0x22)
        } else {
            ca(t.bg_surface, 0)
        })
        .font_family(theme::FONT_UI)
        .font_weight(if enabled && active {
            FontWeight::MEDIUM
        } else {
            FontWeight::NORMAL
        })
        .text_size(px(11.0))
        .text_color(if !enabled {
            ca(t.text_muted, 0x7A)
        } else if active {
            c(t.accent)
        } else {
            c(t.text_secondary)
        })
        .when(!enabled, |d| d.cursor_default())
        .when(enabled, |d| {
            d.cursor_pointer()
                .hover(move |s| {
                    s.bg(if active {
                        ca(t.accent, 0x30)
                    } else {
                        c(t.bg_hover)
                    })
                    .text_color(if active {
                        c(t.accent)
                    } else {
                        c(t.text_primary)
                    })
                })
                .on_mouse_down(MouseButton::Left, on_click)
        })
        .child(label)
}
