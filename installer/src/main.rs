#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use crossbeam_channel::{Receiver, unbounded};
use gpui::{
    App, Application, Bounds, ClipboardItem, Context, FocusHandle, FontWeight, Image, ImageFormat,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, ParentElement, PathBuilder, Render,
    Rgba, Styled, TitlebarOptions, Window, WindowBounds, WindowControlArea, WindowOptions, canvas,
    div, img, point, prelude::*, px, rgb, rgba, size,
};
use void_reverse_installer::bundle::{
    APP_NAME, APP_VERSION, VersionRelation, compare_versions, format_bytes, read_manifest,
    short_sha256,
};
use void_reverse_installer::crash_guard::install_crash_handlers;
use void_reverse_installer::engine::{InstallEvent, InstallSummary, execute_install};
use void_reverse_installer::win_ops::{
    self, DISK_HEADROOM_BYTES, ExistingInstall, InstallConfig, available_disk_space,
    default_install_dir, detect_existing_install, probe_dir_writable,
};

static PAYLOAD_BUNDLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bundle.vpkg"));
static APP_ICON_PNG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.png"));

const DEFAULT_WIDTH: f32 = 540.0;
const DEFAULT_HEIGHT: f32 = 476.0;
const TITLEBAR_H: f32 = 36.0;
const FOOTER_H: f32 = 56.0;
const WIN_CTRL_W: f32 = 40.0;

const FONT_UI: &str = "Segoe UI";
const FONT_MONO: &str = "Consolas";

// Flat dark native workstation tokens aligned with Void-Reverse Carbon Graphite + primary blue CTA
const BG_BASE: u32 = 0x0F1115;
const BG_FOOTER: u32 = 0x12141A;
const BG_CARD: u32 = 0x15181E;
const BG_CARD_HOVER: u32 = 0x1B1F27;
const BG_INPUT: u32 = 0x0B0D10;
const BG_BTN_SEC: u32 = 0x191D24;
const BG_BTN_SEC_HOVER: u32 = 0x222731;
const BG_BTN_GHOST_HOVER: u32 = 0x1B1F28;
const BG_TRACK: u32 = 0x1F242E;

const BORDER_WINDOW: u32 = 0x262A34;
const BORDER_CHROME: u32 = 0x1C2029;
const BORDER_CARD: u32 = 0x232730;
const BORDER_DIVIDER: u32 = 0x1E222B;
const BORDER_INPUT: u32 = 0x272C36;
const BORDER_BTN_SEC: u32 = 0x2A2F3B;
const BORDER_CHECK_OFF: u32 = 0x353B48;

const TEXT_PRIMARY: u32 = 0xECEEF2;
const TEXT_BODY: u32 = 0xD6DAE3;
const TEXT_SECONDARY: u32 = 0x969EAE;
const TEXT_MUTED: u32 = 0x626A79;

const BLUE_PRIMARY: u32 = 0x3A76F0;
const BLUE_HOVER: u32 = 0x4C86F7;
const BLUE_RIM: u32 = 0x76A7FF;
const BLUE_LINK: u32 = 0x6AA5FF;
const BLUE_LINK_HOVER: u32 = 0x94C0FF;

const STATUS_OK: u32 = 0x58B07B;
const STATUS_WARN: u32 = 0xD4A259;
const STATUS_WARN_TEXT: u32 = 0xE6BF7D;
const STATUS_ERR: u32 = 0xCF6A6A;
const STATUS_ERR_TEXT: u32 = 0xE88D8D;
const CLOSE_HOVER: u32 = 0xC42B1C;

#[inline]
fn c(hex: u32) -> Rgba {
    rgb(hex)
}

#[inline]
fn ca(hex: u32, alpha: u8) -> Rgba {
    rgba((hex << 8) | (alpha as u32))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WizardPage {
    Welcome,
    Options,
    Installing,
    Complete,
}

impl WizardPage {
    fn index(self) -> usize {
        match self {
            WizardPage::Welcome => 0,
            WizardPage::Options => 1,
            WizardPage::Installing => 2,
            WizardPage::Complete => 3,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct CliArgs {
    silent: bool,
    dir: Option<PathBuf>,
    no_desktop: bool,
    no_startmenu: bool,
    no_assoc: bool,
    no_context_menu: bool,
    no_path: bool,
    no_registry: bool,
    preview_page: Option<WizardPage>,
    preview_details: bool,
    preview_error: bool,
    window_size: Option<(f32, f32)>,
}

fn parse_cli_args() -> CliArgs {
    let mut cli = CliArgs::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_ascii_lowercase().as_str() {
            "--silent" | "/s" | "-s" => cli.silent = true,
            "--dir" | "/d" => {
                if let Some(d) = args.next() {
                    cli.dir = Some(PathBuf::from(d.trim_matches('"')));
                }
            }
            "--no-desktop" => cli.no_desktop = true,
            "--no-startmenu" | "--no-start-menu" => cli.no_startmenu = true,
            "--no-assoc" => cli.no_assoc = true,
            "--no-context-menu" => cli.no_context_menu = true,
            "--no-path" => cli.no_path = true,
            "--no-registry" => cli.no_registry = true,
            "--details" => cli.preview_details = true,
            "--page" => {
                if let Some(p) = args.next() {
                    cli.preview_page = match p.to_ascii_lowercase().as_str() {
                        "welcome" => Some(WizardPage::Welcome),
                        "options" | "dest" | "destination" => Some(WizardPage::Options),
                        "installing" | "progress" => Some(WizardPage::Installing),
                        "installing-error" => {
                            cli.preview_error = true;
                            cli.preview_details = true;
                            Some(WizardPage::Installing)
                        }
                        "complete" | "done" => Some(WizardPage::Complete),
                        _ => None,
                    };
                }
            }
            "--size" => {
                if let Some(sz) = args.next()
                    && let Some((ws, hs)) = sz.split_once('x').or_else(|| sz.split_once('X'))
                    && let (Ok(w), Ok(h)) = (ws.trim().parse::<f32>(), hs.trim().parse::<f32>())
                {
                    cli.window_size = Some((w.clamp(480.0, 1280.0), h.clamp(420.0, 900.0)));
                }
            }
            _ => {}
        }
    }
    cli
}

fn build_config_from_cli(cli: &CliArgs, existing: &Option<ExistingInstall>) -> InstallConfig {
    let dir = cli
        .dir
        .clone()
        .or_else(|| existing.as_ref().map(|e| PathBuf::from(&e.install_dir)))
        .unwrap_or_else(default_install_dir);

    InstallConfig {
        install_dir: dir,
        create_start_menu: !cli.no_startmenu,
        create_desktop_shortcut: !cli.no_desktop,
        associate_vrev: !cli.no_assoc,
        add_context_menu: !cli.no_context_menu,
        add_to_path: !cli.no_path,
        register_uninstall: !cli.no_registry,
    }
}

fn is_dir_empty(path: &Path) -> bool {
    match fs::read_dir(path) {
        Ok(mut it) => it.next().is_none(),
        Err(_) => false,
    }
}

/// Computes a cursor-tracking horizontal viewport slice of `text` so long paths stay readable.
/// Returns `(prefix_ellipsis, before_cursor, after_cursor, suffix_ellipsis, window_start_char)`.
fn visible_path_window(
    text: &str,
    cursor_byte: usize,
    max_chars: usize,
) -> (bool, String, String, bool, usize) {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let total = chars.len();
    let cursor_char = chars
        .iter()
        .position(|(b, _)| *b >= cursor_byte)
        .unwrap_or(total);

    if total <= max_chars {
        let before: String = chars[..cursor_char].iter().map(|(_, ch)| *ch).collect();
        let after: String = chars[cursor_char..].iter().map(|(_, ch)| *ch).collect();
        return (false, before, after, false, 0);
    }

    let keep = max_chars.max(8);
    let mut start = if cursor_char > keep.saturating_sub(4) {
        cursor_char.saturating_sub(keep.saturating_sub(4))
    } else {
        0
    };
    if start + keep > total {
        start = total.saturating_sub(keep);
    }
    let end = (start + keep).min(total);
    let prefix = start > 0;
    let suffix = end < total;
    let rel_cursor = cursor_char.clamp(start, end) - start;

    let slice = &chars[start..end];
    let before: String = slice[..rel_cursor].iter().map(|(_, ch)| *ch).collect();
    let after: String = slice[rel_cursor..].iter().map(|(_, ch)| *ch).collect();
    (prefix, before, after, suffix, start)
}

fn char_idx_to_byte(text: &str, char_idx: usize) -> usize {
    text.char_indices()
        .nth(char_idx)
        .map(|(b, _)| b)
        .unwrap_or(text.len())
}

fn truncate_middle_path(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return text.to_string();
    }
    let keep = max_chars - 1;
    let head = (keep * 4) / 10;
    let tail = keep - head;
    let prefix: String = chars[..head].iter().collect();
    let suffix: String = chars[chars.len() - tail..].iter().collect();
    format!("{prefix}\u{2026}{suffix}")
}

fn prev_word_boundary(text: &str, cursor_byte: usize) -> usize {
    let prefix = &text[..cursor_byte.min(text.len())];
    let chars: Vec<(usize, char)> = prefix.char_indices().collect();
    let mut i = chars.len();
    while i > 0 && matches!(chars[i - 1].1, '\\' | '/' | ' ' | '-' | '_' | '.') {
        i -= 1;
    }
    while i > 0 && !matches!(chars[i - 1].1, '\\' | '/' | ' ' | '-' | '_' | '.') {
        i -= 1;
    }
    chars.get(i).map(|(b, _)| *b).unwrap_or(0)
}

struct InstallerApp {
    page: WizardPage,
    config: InstallConfig,
    existing: Option<ExistingInstall>,
    required_bytes: u64,
    payload_file_count: usize,
    dir_text: String,
    dir_cursor: usize,
    dir_select_all: bool,
    dir_text_origin_x: Rc<Cell<f32>>,
    dir_window_start_char: Rc<Cell<usize>>,
    dir_has_prefix_ellipsis: Rc<Cell<bool>>,
    disk_free_bytes: Option<u64>,
    dir_writable_err: Option<String>,
    progress: f32,
    progress_headline: String,
    log_lines: Vec<(bool, String)>,
    show_details: bool,
    log_copied: bool,
    install_error: Option<String>,
    complete_error: Option<String>,
    summary: Option<InstallSummary>,
    launch_after_finish: bool,
    rx: Option<Receiver<InstallEvent>>,
    root_focus: FocusHandle,
    dir_focus: FocusHandle,
    icon_img: Arc<Image>,
    icon_applied: bool,
}

impl InstallerApp {
    fn new(cli: CliArgs, cx: &mut Context<Self>) -> Self {
        let existing = detect_existing_install();
        let config = build_config_from_cli(&cli, &existing);
        let dir_text = config.install_dir.to_string_lossy().into_owned();
        let dir_cursor = dir_text.len();

        let parsed_manifest = read_manifest(PAYLOAD_BUNDLE).ok().map(|(m, _)| m);
        let (required_bytes, payload_file_count) = match &parsed_manifest {
            Some(m) if m.total_uncompressed > 0 => (m.total_uncompressed, m.files.len()),
            _ => (0, 0),
        };

        let disk_free_bytes = available_disk_space(&config.install_dir).map(|(a, _)| a);
        let dir_writable_err = probe_dir_writable(&config.install_dir).err();
        let icon_img = Arc::new(Image::from_bytes(ImageFormat::Png, APP_ICON_PNG.to_vec()));

        let mut app = Self {
            page: cli.preview_page.unwrap_or(WizardPage::Welcome),
            config,
            existing,
            required_bytes,
            payload_file_count,
            dir_text,
            dir_cursor,
            dir_select_all: false,
            dir_text_origin_x: Rc::new(Cell::new(0.0)),
            dir_window_start_char: Rc::new(Cell::new(0)),
            dir_has_prefix_ellipsis: Rc::new(Cell::new(false)),
            disk_free_bytes,
            dir_writable_err,
            progress: 0.0,
            progress_headline: "Preparing installation...".to_string(),
            log_lines: Vec::new(),
            show_details: cli.preview_details,
            log_copied: false,
            install_error: None,
            complete_error: None,
            summary: None,
            launch_after_finish: true,
            rx: None,
            root_focus: cx.focus_handle(),
            dir_focus: cx.focus_handle(),
            icon_img,
            icon_applied: false,
        };

        // Deterministic previews powered by real embedded bundle manifest metadata.
        match cli.preview_page {
            Some(WizardPage::Installing) => {
                let mut logs = vec![(
                    true,
                    format!("Prepared target directory {}", app.config.install_dir.display()),
                )];
                let total = parsed_manifest
                    .as_ref()
                    .map(|m| m.total_uncompressed)
                    .filter(|&v| v > 0)
                    .unwrap_or(14_900_000);
                let partial = (total as f64 * 0.68) as u64;
                if let Some(m) = &parsed_manifest {
                    for f in &m.files {
                        if !f.rel_path.eq_ignore_ascii_case("void-reverse.exe") {
                            logs.push((
                                true,
                                format!(
                                    "Verified {} ({}, sha256 {}...)",
                                    f.rel_path,
                                    format_bytes(f.uncompressed_size),
                                    short_sha256(&f.sha256, 12)
                                ),
                            ));
                        }
                    }
                }
                if cli.preview_error {
                    let msg = format!(
                        "Void-Reverse is currently running ({}). Close it and try again.",
                        app.config.install_dir.join("void-reverse.exe").display()
                    );
                    logs.push((false, msg.clone()));
                    app.progress = 0.68;
                    app.progress_headline = "Installation interrupted".to_string();
                    app.install_error = Some(msg);
                    app.show_details = true;
                } else {
                    logs.push((true, "Extracting void-reverse.exe...".to_string()));
                    app.progress = 0.68;
                    app.progress_headline = format!(
                        "Extracting void-reverse.exe ({} / {})",
                        format_bytes(partial),
                        format_bytes(total)
                    );
                }
                app.log_lines = logs;
            }
            Some(WizardPage::Complete) => {
                app.progress = 1.0;
                app.progress_headline = "Installation complete.".to_string();
                let mut shortcuts = Vec::new();
                if app.config.create_start_menu {
                    shortcuts.push("Start Menu".to_string());
                }
                if app.config.create_desktop_shortcut {
                    shortcuts.push("Desktop".to_string());
                }
                let mut integrations = Vec::new();
                if app.config.register_uninstall {
                    integrations.push("Apps & Features".to_string());
                }
                if app.config.associate_vrev {
                    integrations.push(".vrev/.voidproj".to_string());
                }
                if app.config.add_context_menu {
                    integrations.push("Context Menu".to_string());
                }
                if app.config.add_to_path {
                    integrations.push("PATH".to_string());
                }
                app.summary = Some(InstallSummary {
                    install_dir: app.config.install_dir.clone(),
                    files_installed: app.payload_file_count.max(4),
                    total_bytes: app.required_bytes,
                    shortcuts,
                    integrations,
                });
            }
            _ => {}
        }

        app
    }

    fn is_installing(&self) -> bool {
        self.page == WizardPage::Installing && self.rx.is_some()
    }

    fn required_with_headroom(&self) -> u64 {
        self.required_bytes.saturating_add(DISK_HEADROOM_BYTES)
    }

    fn has_enough_space(&self) -> bool {
        match self.disk_free_bytes {
            Some(avail) => avail >= self.required_with_headroom(),
            None => true,
        }
    }

    fn can_install(&self) -> bool {
        !self.dir_text.trim().is_empty()
            && self.dir_writable_err.is_none()
            && self.has_enough_space()
    }

    fn version_relation(&self) -> Option<(&ExistingInstall, VersionRelation)> {
        self.existing
            .as_ref()
            .map(|e| (e, compare_versions(&e.version, APP_VERSION)))
    }

    fn primary_action_label(&self) -> &'static str {
        match self.version_relation() {
            Some((_, VersionRelation::Upgrade)) => "Update",
            Some((_, VersionRelation::Reinstall)) => "Reinstall",
            Some((_, VersionRelation::Downgrade)) => "Downgrade",
            _ => "Install",
        }
    }

    fn enabled_items_summary(&self) -> String {
        let mut items: Vec<&'static str> = Vec::new();
        if self.config.create_start_menu {
            items.push("Start Menu");
        }
        if self.config.create_desktop_shortcut {
            items.push("Desktop");
        }
        if self.config.associate_vrev {
            items.push(".vrev/.voidproj");
        }
        if self.config.add_context_menu {
            items.push("Context Menu");
        }
        if self.config.add_to_path {
            items.push("PATH");
        }
        if items.is_empty() {
            "Application files only".to_string()
        } else {
            items.join(", ")
        }
    }

    fn sync_dir_metadata(&mut self) {
        let p = PathBuf::from(self.dir_text.trim().trim_matches('"'));
        self.config.install_dir = p.clone();
        self.disk_free_bytes = available_disk_space(&p).map(|(a, _)| a);
        self.dir_writable_err = probe_dir_writable(&p).err();
    }

    fn blur_dir_input(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.dir_focus.is_focused(window) || self.dir_select_all {
            self.dir_select_all = false;
            self.root_focus.focus(window);
            cx.notify();
        }
    }

    fn start_install(&mut self, cx: &mut Context<Self>) {
        // Guard against double-click / Enter re-entry race while an install is active.
        if self.rx.is_some() {
            return;
        }
        self.sync_dir_metadata();
        if !self.can_install() {
            self.page = WizardPage::Options;
            cx.notify();
            return;
        }
        self.page = WizardPage::Installing;
        self.progress = 0.02;
        self.progress_headline = "Starting installation...".to_string();
        self.log_lines.clear();
        self.install_error = None;
        self.complete_error = None;
        self.summary = None;
        self.show_details = false;
        self.log_copied = false;

        let (tx, rx) = unbounded::<InstallEvent>();
        self.rx = Some(rx);
        let cfg = self.config.clone();

        std::thread::spawn(move || {
            let tx_ev = tx.clone();
            match execute_install(PAYLOAD_BUNDLE, &cfg, move |ev| {
                let _ = tx_ev.send(ev);
            }) {
                Ok(summary) => {
                    let _ = tx.send(InstallEvent::Finished(summary));
                }
                Err(e) => {
                    let _ = tx.send(InstallEvent::Failed(format!("{e:#}")));
                }
            }
        });

        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(35))
                    .await;
                let keep_going = this
                    .update(cx, |view, cx| view.poll_install_events(cx))
                    .unwrap_or(false);
                if !keep_going {
                    break;
                }
            }
        })
        .detach();

        cx.notify();
    }

    fn poll_install_events(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(rx) = &self.rx else {
            return false;
        };
        let mut changed = false;
        let mut done = false;
        while let Ok(ev) = rx.try_recv() {
            changed = true;
            match ev {
                InstallEvent::Progress { percent, headline } => {
                    self.progress = percent.clamp(0.0, 1.0);
                    self.progress_headline = headline;
                }
                InstallEvent::Log { ok, message } => {
                    self.log_lines.push((ok, message));
                }
                InstallEvent::Finished(summary) => {
                    self.progress = 1.0;
                    self.summary = Some(summary);
                    self.page = WizardPage::Complete;
                    done = true;
                }
                InstallEvent::Failed(err) => {
                    self.log_lines.push((false, err.clone()));
                    self.progress_headline = "Installation interrupted".to_string();
                    self.install_error = Some(err);
                    self.show_details = true;
                    done = true;
                }
            }
        }
        if done {
            self.rx = None;
        }
        if changed {
            cx.notify();
        }
        !done && self.rx.is_some()
    }

    fn finish_wizard(&mut self, cx: &mut Context<Self>) {
        if self.launch_after_finish {
            let dir = self
                .summary
                .as_ref()
                .map(|s| s.install_dir.clone())
                .unwrap_or_else(|| self.config.install_dir.clone());
            if let Err(err) = win_ops::launch_installed_app(&dir) {
                self.complete_error = Some(format!("Installed successfully, but launch failed: {err}"));
                cx.notify();
                return;
            }
        }
        cx.quit();
    }

    fn open_installed_folder(&mut self, cx: &mut Context<Self>) {
        let dir = self
            .summary
            .as_ref()
            .map(|s| s.install_dir.clone())
            .unwrap_or_else(|| self.config.install_dir.clone());
        if let Err(err) = win_ops::open_folder_in_explorer(&dir) {
            self.complete_error = Some(format!("Could not open folder: {err}"));
            cx.notify();
        }
    }

    fn browse_install_dir(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.blur_dir_input(window, cx);
        let mut dialog = rfd::FileDialog::new().set_title("Select Install Location");
        if self.config.install_dir.exists() {
            dialog = dialog.set_directory(&self.config.install_dir);
        } else if let Some(parent) = self.config.install_dir.parent()
            && parent.exists()
        {
            dialog = dialog.set_directory(parent);
        }
        if let Some(mut picked) = dialog.pick_folder() {
            // Only append \Void-Reverse when user selects a populated general folder (e.g. D:\Tools)
            // that is not already a Void-Reverse directory. Respect empty custom folders verbatim.
            let leaf = picked
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let already_app_dir = leaf == "void-reverse" || picked.join("void-reverse.exe").is_file();
            if !already_app_dir && !is_dir_empty(&picked) {
                picked = picked.join("Void-Reverse");
            }
            self.dir_text = picked.to_string_lossy().into_owned();
            self.dir_cursor = self.dir_text.len();
            self.dir_select_all = false;
            self.sync_dir_metadata();
            self.install_error = None;
            cx.notify();
        }
    }

    fn handle_root_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        let key = ks.key.as_str();

        if self.page == WizardPage::Options && self.dir_focus.is_focused(window) {
            match key {
                "escape" => {
                    self.blur_dir_input(window, cx);
                    return;
                }
                "tab" => {
                    self.blur_dir_input(window, cx);
                    return;
                }
                "enter" => {
                    self.blur_dir_input(window, cx);
                    if self.can_install() {
                        self.start_install(cx);
                    }
                    return;
                }
                _ => return,
            }
        }

        match key {
            "enter" => match self.page {
                WizardPage::Welcome => self.start_install(cx),
                WizardPage::Options => {
                    if self.can_install() {
                        self.start_install(cx);
                    }
                }
                WizardPage::Installing => {
                    if self.install_error.is_some() && self.rx.is_none() {
                        self.start_install(cx);
                    }
                }
                WizardPage::Complete => self.finish_wizard(cx),
            },
            "escape" => match self.page {
                WizardPage::Welcome => cx.quit(),
                WizardPage::Options => {
                    self.page = WizardPage::Welcome;
                    cx.notify();
                }
                WizardPage::Installing => {
                    if self.install_error.is_some() && self.rx.is_none() {
                        self.install_error = None;
                        self.page = WizardPage::Options;
                        cx.notify();
                    }
                }
                WizardPage::Complete => cx.quit(),
            },
            "tab" => {
                if self.page == WizardPage::Options {
                    self.dir_focus.focus(window);
                    self.dir_select_all = true;
                    self.dir_cursor = self.dir_text.len();
                    cx.notify();
                }
            }
            "space" => {
                if self.page == WizardPage::Complete {
                    self.launch_after_finish = !self.launch_after_finish;
                    cx.notify();
                }
            }
            _ => {}
        }
    }

    fn delete_selection_if_all(&mut self) -> bool {
        if self.dir_select_all {
            self.dir_text.clear();
            self.dir_cursor = 0;
            self.dir_select_all = false;
            true
        } else {
            false
        }
    }

    fn handle_dir_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.page != WizardPage::Options || !self.dir_focus.is_focused(window) {
            return;
        }
        if self.dir_cursor > self.dir_text.len() || !self.dir_text.is_char_boundary(self.dir_cursor)
        {
            self.dir_cursor = self.dir_text.len();
        }
        let ks = &ev.keystroke;
        let key = ks.key.as_str();

        if ks.modifiers.control {
            match key {
                "a" | "A" => {
                    self.dir_select_all = !self.dir_text.is_empty();
                    self.dir_cursor = self.dir_text.len();
                    cx.notify();
                    return;
                }
                "c" | "C" => {
                    cx.write_to_clipboard(ClipboardItem::new_string(self.dir_text.clone()));
                    return;
                }
                "x" | "X" => {
                    if !self.dir_text.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.dir_text.clone()));
                        self.dir_text.clear();
                        self.dir_cursor = 0;
                        self.dir_select_all = false;
                        self.sync_dir_metadata();
                        cx.notify();
                    }
                    return;
                }
                "v" | "V" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        let clean: String = text
                            .chars()
                            .filter(|ch| *ch != '\r' && *ch != '\n')
                            .collect();
                        self.delete_selection_if_all();
                        self.dir_text.insert_str(self.dir_cursor, &clean);
                        self.dir_cursor += clean.len();
                        self.sync_dir_metadata();
                        cx.notify();
                    }
                    return;
                }
                "backspace" => {
                    if !self.delete_selection_if_all() && self.dir_cursor > 0 {
                        let start = prev_word_boundary(&self.dir_text, self.dir_cursor);
                        self.dir_text.drain(start..self.dir_cursor);
                        self.dir_cursor = start;
                    }
                    self.sync_dir_metadata();
                    cx.notify();
                    return;
                }
                "left" => {
                    self.dir_select_all = false;
                    self.dir_cursor = prev_word_boundary(&self.dir_text, self.dir_cursor);
                    cx.notify();
                    return;
                }
                _ => return,
            }
        }

        match key {
            "backspace" => {
                if self.delete_selection_if_all() {
                    self.sync_dir_metadata();
                    cx.notify();
                } else if self.dir_cursor > 0 {
                    let mut prev = self.dir_cursor - 1;
                    while prev > 0 && !self.dir_text.is_char_boundary(prev) {
                        prev -= 1;
                    }
                    self.dir_text.drain(prev..self.dir_cursor);
                    self.dir_cursor = prev;
                    self.sync_dir_metadata();
                    cx.notify();
                }
            }
            "delete" => {
                if self.delete_selection_if_all() {
                    self.sync_dir_metadata();
                    cx.notify();
                } else if self.dir_cursor < self.dir_text.len() {
                    let mut next = self.dir_cursor + 1;
                    while next < self.dir_text.len() && !self.dir_text.is_char_boundary(next) {
                        next += 1;
                    }
                    self.dir_text.drain(self.dir_cursor..next);
                    self.sync_dir_metadata();
                    cx.notify();
                }
            }
            "left" => {
                if self.dir_select_all {
                    self.dir_select_all = false;
                    self.dir_cursor = 0;
                    cx.notify();
                } else if self.dir_cursor > 0 {
                    let mut prev = self.dir_cursor - 1;
                    while prev > 0 && !self.dir_text.is_char_boundary(prev) {
                        prev -= 1;
                    }
                    self.dir_cursor = prev;
                    cx.notify();
                }
            }
            "right" => {
                if self.dir_select_all {
                    self.dir_select_all = false;
                    self.dir_cursor = self.dir_text.len();
                    cx.notify();
                } else if self.dir_cursor < self.dir_text.len() {
                    let mut next = self.dir_cursor + 1;
                    while next < self.dir_text.len() && !self.dir_text.is_char_boundary(next) {
                        next += 1;
                    }
                    self.dir_cursor = next;
                    cx.notify();
                }
            }
            "home" => {
                self.dir_select_all = false;
                self.dir_cursor = 0;
                cx.notify();
            }
            "end" => {
                self.dir_select_all = false;
                self.dir_cursor = self.dir_text.len();
                cx.notify();
            }
            "escape" | "tab" | "enter" => {
                // Propagate to root handler cleanly.
            }
            _ => {
                if let Some(ch_str) = &ks.key_char
                    && !ks.modifiers.alt
                    && !ks.modifiers.platform
                    && !ch_str.chars().any(|ch| ch.is_control())
                {
                    self.delete_selection_if_all();
                    self.dir_text.insert_str(self.dir_cursor, ch_str);
                    self.dir_cursor += ch_str.len();
                    self.sync_dir_metadata();
                    cx.notify();
                }
            }
        }
    }

    fn copy_log_to_clipboard(&mut self, cx: &mut Context<Self>) {
        if self.log_lines.is_empty() {
            return;
        }
        let text: String = self
            .log_lines
            .iter()
            .map(|(ok, line)| format!("{} {line}", if *ok { "[OK]" } else { "[ERR]" }))
            .collect::<Vec<_>>()
            .join("\r\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.log_copied = true;
        cx.notify();
    }

    // =========================================================================
    // Chrome: Titlebar & Footer
    // =========================================================================

    fn render_titlebar(&self) -> impl IntoElement {
        let cur = self.page.index();
        let all_done = self.page == WizardPage::Complete;
        let locked = self.is_installing();
        let close_dimmed =
            locked || (self.page == WizardPage::Installing && self.install_error.is_none());

        let step_dots = (0..4usize).map(|idx| {
            let is_active = !all_done && idx == cur;
            let is_done = all_done || idx < cur;
            let (w_px, col) = if is_active {
                if self.install_error.is_some() && self.page == WizardPage::Installing {
                    (14.0, STATUS_ERR)
                } else {
                    (14.0, BLUE_PRIMARY)
                }
            } else if is_done {
                (5.0, STATUS_OK)
            } else {
                (5.0, 0x2A2F3A)
            };
            div()
                .w(px(w_px))
                .h(px(4.5))
                .rounded(px(999.0))
                .bg(c(col))
        });

        let close_btn = if locked {
            div()
                .id("win-close-locked")
                .w(px(WIN_CTRL_W))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .child(render_close_glyph(0x3D4350))
                .into_any_element()
        } else {
            div()
                .id("win-close")
                .window_control_area(WindowControlArea::Close)
                .w(px(WIN_CTRL_W))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .when(!close_dimmed, |d| d.hover(|s| s.bg(c(CLOSE_HOVER))))
                .child(render_close_glyph(if close_dimmed {
                    0x3D4350
                } else {
                    TEXT_SECONDARY
                }))
                .into_any_element()
        };

        div()
            .id("setup-titlebar")
            .h(px(TITLEBAR_H))
            .w_full()
            .flex_shrink_0()
            .bg(c(BG_BASE))
            .border_b_1()
            .border_color(c(BORDER_CHROME))
            .flex()
            .items_center()
            .child(
                div()
                    .id("setup-titlebar-drag")
                    .window_control_area(WindowControlArea::Drag)
                    .flex_1()
                    .h_full()
                    .px(px(16.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .w(px(140.0))
                            .flex_shrink_0()
                            .font_family(FONT_UI)
                            .font_weight(FontWeight::MEDIUM)
                            .text_size(px(11.5))
                            .text_color(c(TEXT_MUTED))
                            .child("Void-Reverse Setup"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .children(step_dots),
                    )
                    // Balances left 140px label against 2*40px right window controls for 0.0px centering
                    .child(div().w(px(60.0)).flex_shrink_0()),
            )
            .child(
                div()
                    .h_full()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .id("win-min")
                            .window_control_area(WindowControlArea::Min)
                            .w(px(WIN_CTRL_W))
                            .h_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .hover(|s| s.bg(c(BG_BTN_GHOST_HOVER)))
                            .child(div().w(px(9.5)).h(px(1.0)).bg(c(TEXT_SECONDARY))),
                    )
                    .child(close_btn),
            )
    }

    fn render_footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match self.page {
            WizardPage::Welcome => {
                let cta_label = self.primary_action_label();
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(render_ghost_btn(
                        "btn-cancel",
                        "Cancel",
                        cx.listener(|_this, _ev, _w, cx| cx.quit()),
                    ))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(render_secondary_btn(
                                "btn-options",
                                "Options",
                                cx.listener(|this, _ev, _w, cx| {
                                    this.page = WizardPage::Options;
                                    cx.notify();
                                }),
                            ))
                            .child(render_primary_btn(
                                "btn-install-now",
                                cta_label,
                                true,
                                true,
                                cx.listener(|this, _ev, _w, cx| this.start_install(cx)),
                            )),
                    )
                    .into_any_element()
            }
            WizardPage::Options => {
                let can_go = self.can_install();
                let cta_label = self.primary_action_label();
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(render_secondary_btn(
                        "btn-back",
                        "Back",
                        cx.listener(|this, _ev, window, cx| {
                            this.blur_dir_input(window, cx);
                            this.page = WizardPage::Welcome;
                            cx.notify();
                        }),
                    ))
                    .child(render_primary_btn(
                        "btn-install-opt",
                        cta_label,
                        true,
                        can_go,
                        cx.listener(|this, _ev, window, cx| {
                            this.blur_dir_input(window, cx);
                            this.start_install(cx);
                        }),
                    ))
                    .into_any_element()
            }
            WizardPage::Installing => {
                if self.install_error.is_some() && self.rx.is_none() {
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(render_secondary_btn(
                            "btn-err-back",
                            "Back",
                            cx.listener(|this, _ev, _w, cx| {
                                this.install_error = None;
                                this.page = WizardPage::Options;
                                cx.notify();
                            }),
                        ))
                        .child(render_primary_btn(
                            "btn-err-retry",
                            "Retry",
                            false,
                            true,
                            cx.listener(|this, _ev, _w, cx| this.start_install(cx)),
                        ))
                        .into_any_element()
                } else {
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .font_family(FONT_UI)
                                .text_size(px(11.5))
                                .text_color(c(TEXT_MUTED))
                                .child("Please keep this window open."),
                        )
                        .child(render_primary_btn(
                            "btn-installing-disabled",
                            "Installing...",
                            false,
                            false,
                            |_ev, _w, _cx| {},
                        ))
                        .into_any_element()
                }
            }
            WizardPage::Complete => div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .child(render_secondary_btn(
                    "btn-open-folder",
                    "Open Folder",
                    cx.listener(|this, _ev, _w, cx| this.open_installed_folder(cx)),
                ))
                .child(render_primary_btn(
                    "btn-done",
                    "Done",
                    false,
                    true,
                    cx.listener(|this, _ev, _w, cx| this.finish_wizard(cx)),
                ))
                .into_any_element(),
        };

        div()
            .h(px(FOOTER_H))
            .w_full()
            .flex_shrink_0()
            .bg(c(BG_FOOTER))
            .border_t_1()
            .border_color(c(BORDER_DIVIDER))
            .px(px(24.0))
            .flex()
            .items_center()
            .child(content)
    }

    // =========================================================================
    // Pages (all mathematically bounded inside 382px vertical body budget)
    // =========================================================================

    fn render_welcome_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let size_str = if self.required_bytes > 0 {
            format_bytes(self.required_bytes)
        } else {
            "Unpacked".to_string()
        };
        let subtitle = format!("v{APP_VERSION}  \u{00B7}  Windows x64  \u{00B7}  {size_str}");
        let location_text =
            truncate_middle_path(&self.config.install_dir.to_string_lossy(), 46);
        let includes_text = self.enabled_items_summary();

        let status_badge = self.version_relation().map(|(prev, rel)| {
            let (label, bg_hex, bg_a, bd_hex, bd_a, fg_hex) = match rel {
                VersionRelation::Upgrade => (
                    format!("Update from v{}", prev.version),
                    BLUE_PRIMARY,
                    0x22,
                    BLUE_PRIMARY,
                    0x66,
                    0x88B8FF,
                ),
                VersionRelation::Reinstall => (
                    format!("Reinstall v{}", prev.version),
                    0x242933,
                    0xFF,
                    0x343B49,
                    0xFF,
                    TEXT_SECONDARY,
                ),
                VersionRelation::Downgrade => (
                    format!("Downgrade from v{}", prev.version),
                    STATUS_WARN,
                    0x20,
                    STATUS_WARN,
                    0x66,
                    STATUS_WARN_TEXT,
                ),
                VersionRelation::Unknown => (
                    "Existing installation found".to_string(),
                    0x242933,
                    0xFF,
                    0x343B49,
                    0xFF,
                    TEXT_SECONDARY,
                ),
            };
            div()
                .mt(px(12.0))
                .h(px(22.0))
                .px(px(10.0))
                .rounded(px(999.0))
                .bg(ca(bg_hex, bg_a))
                .border_1()
                .border_color(ca(bd_hex, bd_a))
                .flex()
                .items_center()
                .font_family(FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(11.0))
                .text_color(c(fg_hex))
                .child(label)
        });

        let preflight_note = if self.dir_writable_err.is_some() {
            Some("Default location needs Administrator permissions — pick a user folder in Options.")
        } else if !self.has_enough_space() {
            Some("Not enough free disk space at the target drive — change location in Options.")
        } else {
            None
        };

        div()
            .size_full()
            .px(px(24.0))
            .py(px(20.0))
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .child(
                div()
                    .w(px(56.0))
                    .h(px(56.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(img(self.icon_img.clone()).w(px(54.0)).h(px(54.0))),
            )
            .child(
                div()
                    .mt(px(14.0))
                    .font_family(FONT_UI)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(22.0))
                    .text_color(c(TEXT_PRIMARY))
                    .child(APP_NAME),
            )
            .child(
                div()
                    .mt(px(4.0))
                    .font_family(FONT_UI)
                    .font_weight(FontWeight::NORMAL)
                    .text_size(px(12.0))
                    .text_color(c(TEXT_SECONDARY))
                    .child(subtitle),
            )
            .children(status_badge)
            .child(
                div()
                    .mt(px(24.0))
                    .w_full()
                    .bg(c(BG_CARD))
                    .border_1()
                    .border_color(c(BORDER_CARD))
                    .rounded(px(8.0))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .h(px(40.0))
                            .px(px(14.0))
                            .border_b_1()
                            .border_color(c(BORDER_DIVIDER))
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .w(px(62.0))
                                    .flex_shrink_0()
                                    .font_family(FONT_UI)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_size(px(11.5))
                                    .text_color(c(TEXT_MUTED))
                                    .child("Location"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .font_family(FONT_MONO)
                                    .text_size(px(11.0))
                                    .text_color(c(TEXT_BODY))
                                    .child(location_text),
                            )
                            .child(
                                div()
                                    .id("link-change-dir")
                                    .flex_shrink_0()
                                    .font_family(FONT_UI)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_size(px(11.5))
                                    .text_color(c(BLUE_LINK))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(c(BLUE_LINK_HOVER)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.page = WizardPage::Options;
                                            cx.notify();
                                        }),
                                    )
                                    .child("Change"),
                            ),
                    )
                    .child(
                        div()
                            .h(px(40.0))
                            .px(px(14.0))
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .w(px(62.0))
                                    .flex_shrink_0()
                                    .font_family(FONT_UI)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_size(px(11.5))
                                    .text_color(c(TEXT_MUTED))
                                    .child("Includes"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .font_family(FONT_UI)
                                    .text_size(px(11.5))
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(includes_text),
                            ),
                    ),
            )
            .children(preflight_note.map(|note| {
                div()
                    .mt(px(10.0))
                    .w_full()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(ca(STATUS_WARN, 0x16))
                    .border_1()
                    .border_color(ca(STATUS_WARN, 0x55))
                    .font_family(FONT_UI)
                    .text_size(px(11.0))
                    .text_color(c(STATUS_WARN_TEXT))
                    .child(note)
            }))
    }

    fn render_options_page(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_dir_focused = self.dir_focus.is_focused(window);
        let space_ok = self.has_enough_space();
        let has_err = self.dir_writable_err.is_some() || !space_ok || self.dir_text.trim().is_empty();

        let input_border = if has_err {
            STATUS_WARN
        } else if is_dir_focused {
            BLUE_PRIMARY
        } else {
            BORDER_INPUT
        };

        let free_label = match self.disk_free_bytes {
            Some(avail) => format!("{} free", format_bytes(avail)),
            None => "free space unavailable".to_string(),
        };
        let req_label = if self.required_bytes > 0 {
            format!("{} required", format_bytes(self.required_bytes))
        } else {
            "Unpacked".to_string()
        };

        let (status_label, status_col) = if self.dir_text.trim().is_empty() {
            ("Path required", STATUS_ERR_TEXT)
        } else if let Some(err) = &self.dir_writable_err {
            if err.contains("No write permission") {
                ("Admin required", STATUS_WARN_TEXT)
            } else {
                ("Invalid path", STATUS_ERR_TEXT)
            }
        } else if !space_ok {
            ("Low disk space", STATUS_ERR_TEXT)
        } else {
            ("Ready", STATUS_OK)
        };

        let alert_info: Option<(String, u32, u32)> = if let Some(err) = &self.dir_writable_err {
            let is_perm = err.contains("No write permission");
            Some((
                err.clone(),
                if is_perm { STATUS_WARN } else { STATUS_ERR },
                if is_perm { STATUS_WARN_TEXT } else { STATUS_ERR_TEXT },
            ))
        } else if !space_ok {
            let avail = self.disk_free_bytes.unwrap_or(0);
            Some((
                format!(
                    "Need {} free ({} available). Pick a drive with more space.",
                    format_bytes(self.required_with_headroom()),
                    format_bytes(avail)
                ),
                STATUS_ERR,
                STATUS_ERR_TEXT,
            ))
        } else {
            None
        };

        let (prefix_ell, before, after, suffix_ell, start_char) =
            visible_path_window(&self.dir_text, self.dir_cursor, 49);
        self.dir_window_start_char.set(start_char);
        self.dir_has_prefix_ellipsis.set(prefix_ell);
        let origin_tracker = self.dir_text_origin_x.clone();

        let text_content = if self.dir_text.is_empty() {
            div()
                .flex()
                .items_center()
                .when(is_dir_focused, |d| {
                    d.child(div().w(px(1.5)).h(px(13.0)).bg(c(BLUE_PRIMARY)))
                })
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(c(TEXT_MUTED))
                        .child("Enter install folder..."),
                )
                .into_any_element()
        } else if is_dir_focused && self.dir_select_all {
            let full_slice = format!("{before}{after}");
            div()
                .flex()
                .items_center()
                .overflow_hidden()
                .whitespace_nowrap()
                .when(prefix_ell, |d| {
                    d.child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(11.0))
                            .text_color(c(TEXT_MUTED))
                            .child("\u{2026}"),
                    )
                })
                .child(
                    div()
                        .px(px(2.0))
                        .rounded(px(2.0))
                        .bg(ca(BLUE_PRIMARY, 0x5A))
                        .font_family(FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(c(0xFFFFFF))
                        .child(full_slice),
                )
                .into_any_element()
        } else {
            div()
                .flex()
                .items_center()
                .overflow_hidden()
                .whitespace_nowrap()
                .when(prefix_ell, |d| {
                    d.child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(11.0))
                            .text_color(c(TEXT_MUTED))
                            .child("\u{2026}"),
                    )
                })
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(c(TEXT_BODY))
                        .child(before),
                )
                .when(is_dir_focused, |d| {
                    d.child(div().w(px(1.5)).h(px(13.0)).bg(c(BLUE_PRIMARY)))
                })
                .child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(c(TEXT_BODY))
                        .child(after),
                )
                .when(suffix_ell, |d| {
                    d.child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(11.0))
                            .text_color(c(TEXT_MUTED))
                            .child("\u{2026}"),
                    )
                })
                .into_any_element()
        };

        let has_alert = alert_info.is_some();
        let row_h = if has_alert { 30.0 } else { 32.0 };

        div()
            .id("options-body")
            .size_full()
            .px(px(24.0))
            .pt(px(14.0))
            .pb(px(10.0))
            .flex()
            .flex_col()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.blur_dir_input(window, cx);
                }),
            )
            // Heading
            .child(
                div()
                    .font_family(FONT_UI)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(15.0))
                    .text_color(c(TEXT_PRIMARY))
                    .child("Install Options"),
            )
            // Destination section
            .child(
                div()
                    .mt(px(11.0))
                    .font_family(FONT_UI)
                    .font_weight(FontWeight::MEDIUM)
                    .text_size(px(11.0))
                    .text_color(c(TEXT_SECONDARY))
                    .child("Location"),
            )
            .child(
                div()
                    .mt(px(5.0))
                    .w_full()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("dir-input-box")
                            .track_focus(&self.dir_focus)
                            .on_key_down(cx.listener(|this, ev, window, cx| {
                                this.handle_dir_key(ev, window, cx);
                            }))
                            .relative()
                            .flex_1()
                            .min_w_0()
                            .h(px(32.0))
                            .px(px(10.0))
                            .rounded(px(6.0))
                            .bg(c(BG_INPUT))
                            .border_1()
                            .border_color(c(input_border))
                            .overflow_hidden()
                            .flex()
                            .items_center()
                            .cursor_text()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &gpui::MouseDownEvent, window, cx| {
                                    cx.stop_propagation();
                                    this.dir_focus.focus(window);
                                    if ev.click_count >= 2 {
                                        this.dir_select_all = !this.dir_text.is_empty();
                                        this.dir_cursor = this.dir_text.len();
                                    } else {
                                        this.dir_select_all = false;
                                        let click_x: f32 = ev.position.x.into();
                                        let origin_x = this.dir_text_origin_x.get();
                                        let char_w = 6.05_f32; // Consolas 11px advance
                                        let ell_offset = if this.dir_has_prefix_ellipsis.get() {
                                            char_w
                                        } else {
                                            0.0
                                        };
                                        let rel = ((click_x - origin_x - ell_offset).max(0.0)
                                            / char_w)
                                            .round()
                                            as usize;
                                        let target_char = this.dir_window_start_char.get() + rel;
                                        this.dir_cursor =
                                            char_idx_to_byte(&this.dir_text, target_char);
                                    }
                                    cx.notify();
                                }),
                            )
                            .child(
                                canvas(
                                    move |bounds, _w, _cx| {
                                        let x: f32 = bounds.origin.x.into();
                                        origin_tracker.set(x);
                                    },
                                    |_, _, _, _| {},
                                )
                                .absolute()
                                .left(px(10.0))
                                .top_0()
                                .w(px(1.0))
                                .h(px(1.0)),
                            )
                            .child(text_content),
                    )
                    .child(render_secondary_btn(
                        "btn-browse",
                        "Browse...",
                        cx.listener(|this, _ev, window, cx| {
                            cx.stop_propagation();
                            this.browse_install_dir(window, cx);
                        }),
                    )),
            )
            // Compact space + readiness line
            .child(
                div()
                    .mt(px(5.0))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(TEXT_MUTED))
                            .child(format!("{req_label}  \u{00B7}  {free_label}")),
                    )
                    .child(
                        div()
                            .font_family(FONT_UI)
                            .font_weight(FontWeight::MEDIUM)
                            .text_size(px(10.5))
                            .text_color(c(status_col))
                            .child(status_label),
                    ),
            )
            // Inline alert when unwritable or insufficient disk space (compact so footer never clips)
            .children(alert_info.map(|(msg, accent, text_col)| {
                div()
                    .mt(px(7.0))
                    .w_full()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(ca(accent, 0x16))
                    .border_1()
                    .border_color(ca(accent, 0x52))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(render_warning_glyph(text_col))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(FONT_UI)
                            .text_size(px(10.5))
                            .line_height(px(14.0))
                            .text_color(c(text_col))
                            .child(msg),
                    )
            }))
            // Unified grouped integrations card with hairline dividers
            .child(
                div()
                    .mt(px(if has_alert { 9.0 } else { 14.0 }))
                    .font_family(FONT_UI)
                    .font_weight(FontWeight::MEDIUM)
                    .text_size(px(11.0))
                    .text_color(c(TEXT_SECONDARY))
                    .child("Integrations"),
            )
            .child(
                div()
                    .mt(px(5.0))
                    .w_full()
                    .bg(c(BG_CARD))
                    .border_1()
                    .border_color(c(BORDER_CARD))
                    .rounded(px(8.0))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .child(render_option_row(
                        "opt-start-menu",
                        row_h,
                        true,
                        self.config.create_start_menu,
                        "Start Menu shortcuts",
                        "Programs / Void-Reverse",
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            cx.stop_propagation();
                            this.blur_dir_input(window, cx);
                            this.config.create_start_menu = !this.config.create_start_menu;
                            cx.notify();
                        }),
                    ))
                    .child(render_option_row(
                        "opt-desktop",
                        row_h,
                        true,
                        self.config.create_desktop_shortcut,
                        "Desktop shortcut",
                        "Void-Reverse.lnk",
                        true,
                        cx.listener(|this, _ev, window, cx| {
                            cx.stop_propagation();
                            this.blur_dir_input(window, cx);
                            this.config.create_desktop_shortcut =
                                !this.config.create_desktop_shortcut;
                            cx.notify();
                        }),
                    ))
                    .child(render_option_row(
                        "opt-assoc",
                        row_h,
                        true,
                        self.config.associate_vrev,
                        "Associate project files",
                        ".vrev .voidproj",
                        true,
                        cx.listener(|this, _ev, window, cx| {
                            cx.stop_propagation();
                            this.blur_dir_input(window, cx);
                            this.config.associate_vrev = !this.config.associate_vrev;
                            cx.notify();
                        }),
                    ))
                    .child(render_option_row(
                        "opt-ctx",
                        row_h,
                        true,
                        self.config.add_context_menu,
                        "Explorer context menu",
                        ".exe .dll .so .sys .elf .dylib .bin",
                        true,
                        cx.listener(|this, _ev, window, cx| {
                            cx.stop_propagation();
                            this.blur_dir_input(window, cx);
                            this.config.add_context_menu = !this.config.add_context_menu;
                            cx.notify();
                        }),
                    ))
                    .child(render_option_row(
                        "opt-path",
                        row_h,
                        false,
                        self.config.add_to_path,
                        "Add to User PATH",
                        "Terminal CLI",
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            cx.stop_propagation();
                            this.blur_dir_input(window, cx);
                            this.config.add_to_path = !this.config.add_to_path;
                            cx.notify();
                        }),
                    )),
            )
    }

    fn render_installing_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pct_val = (self.progress.clamp(0.0, 1.0) * 100.0).round() as u32;
        let has_err = self.install_error.is_some();
        let bar_color = if has_err { STATUS_ERR } else { BLUE_PRIMARY };
        let fill_frac = self.progress.clamp(0.02, 1.0);
        let expanded = self.show_details || has_err;
        let max_visible_lines = if has_err { 5usize } else { 7usize };
        let start_idx = self.log_lines.len().saturating_sub(max_visible_lines);
        let dir_display = truncate_middle_path(&self.config.install_dir.to_string_lossy(), 58);

        let title_text = if has_err {
            "Installation failed"
        } else {
            "Installing Void-Reverse..."
        };

        let header_badge = if has_err {
            div()
                .w(px(34.0))
                .h(px(34.0))
                .rounded(px(999.0))
                .bg(ca(STATUS_ERR, 0x1E))
                .border_1()
                .border_color(ca(STATUS_ERR, 0x66))
                .flex()
                .items_center()
                .justify_center()
                .child(render_warning_glyph(STATUS_ERR_TEXT))
                .into_any_element()
        } else {
            img(self.icon_img.clone())
                .w(px(40.0))
                .h(px(40.0))
                .into_any_element()
        };

        div()
            .size_full()
            .px(px(24.0))
            .pt(px(if has_err {
                14.0
            } else if expanded {
                20.0
            } else {
                16.0
            }))
            .pb(px(14.0))
            .flex()
            .flex_col()
            .items_center()
            .when(!expanded, |d| d.justify_center())
            .child(header_badge)
            .child(
                div()
                    .mt(px(if has_err { 9.0 } else { 12.0 }))
                    .font_family(FONT_UI)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(17.0))
                    .text_color(c(TEXT_PRIMARY))
                    .child(title_text),
            )
            .child(
                div()
                    .mt(px(3.0))
                    .max_w_full()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family(FONT_MONO)
                    .text_size(px(10.5))
                    .text_color(c(TEXT_MUTED))
                    .child(dir_display),
            )
            // Progress bar & caption
            .child(
                div()
                    .mt(px(if has_err {
                        12.0
                    } else if expanded {
                        18.0
                    } else {
                        26.0
                    }))
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .font_family(FONT_UI)
                                    .text_size(px(11.5))
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(self.progress_headline.clone()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(FONT_MONO)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_size(px(11.0))
                                    .text_color(c(if has_err {
                                        STATUS_ERR_TEXT
                                    } else {
                                        TEXT_BODY
                                    }))
                                    .child(format!("{pct_val}%")),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(4.5))
                            .rounded(px(999.0))
                            .bg(c(BG_TRACK))
                            .flex()
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui::relative(fill_frac))
                                    .rounded(px(999.0))
                                    .bg(c(bar_color)),
                            ),
                    ),
            )
            // Compact error box on failure
            .children(self.install_error.as_ref().map(|err| {
                div()
                    .mt(px(10.0))
                    .w_full()
                    .px(px(11.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(ca(STATUS_ERR, 0x18))
                    .border_1()
                    .border_color(ca(STATUS_ERR, 0x58))
                    .font_family(FONT_UI)
                    .text_size(px(10.5))
                    .line_height(px(14.0))
                    .text_color(c(STATUS_ERR_TEXT))
                    .child(err.clone())
            }))
            // Disclosure bar: Show/Hide details + Copy log
            .child(
                div()
                    .mt(px(if has_err { 9.0 } else { 12.0 }))
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .id("btn-toggle-details")
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .font_family(FONT_UI)
                            .font_weight(FontWeight::MEDIUM)
                            .text_size(px(11.0))
                            .text_color(c(TEXT_MUTED))
                            .cursor_pointer()
                            .hover(|s| s.text_color(c(TEXT_BODY)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.show_details = !this.show_details;
                                    cx.notify();
                                }),
                            )
                            .child(render_chevron_glyph(expanded, TEXT_MUTED))
                            .child(if expanded { "Hide details" } else { "Show details" }),
                    )
                    .when(expanded && !self.log_lines.is_empty(), |d| {
                        d.child(
                            div()
                                .id("btn-copy-log")
                                .font_family(FONT_UI)
                                .font_weight(FontWeight::MEDIUM)
                                .text_size(px(11.0))
                                .text_color(c(if self.log_copied { STATUS_OK } else { BLUE_LINK }))
                                .cursor_pointer()
                                .hover(|s| s.text_color(c(BLUE_LINK_HOVER)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.copy_log_to_clipboard(cx);
                                    }),
                                )
                                .child(if self.log_copied { "Copied" } else { "Copy log" }),
                        )
                    }),
            )
            // Collapsible compact log drawer (wraps long paths cleanly; fills available body budget)
            .when(expanded, |d| {
                d.child(
                    div()
                        .id("install-log-drawer")
                        .mt(px(7.0))
                        .w_full()
                        .flex_1()
                        .min_h_0()
                        .max_h(px(160.0))
                        .px(px(10.0))
                        .py(px(8.0))
                        .rounded(px(6.0))
                        .bg(c(BG_INPUT))
                        .border_1()
                        .border_color(c(BORDER_CARD))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(px(4.5))
                        .children(self.log_lines[start_idx..].iter().map(|(ok, msg)| {
                            div()
                                .w_full()
                                .flex()
                                .items_start()
                                .gap(px(7.0))
                                .child(
                                    div()
                                        .mt(px(4.5))
                                        .w(px(5.0))
                                        .h(px(5.0))
                                        .flex_shrink_0()
                                        .rounded(px(999.0))
                                        .bg(c(if *ok { STATUS_OK } else { STATUS_ERR })),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .font_family(FONT_MONO)
                                        .text_size(px(10.0))
                                        .line_height(px(13.5))
                                        .text_color(c(if *ok {
                                            TEXT_SECONDARY
                                        } else {
                                            STATUS_ERR_TEXT
                                        }))
                                        .child(msg.clone()),
                                )
                        })),
                )
            })
    }

    fn render_complete_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (dir_s, size_s, enabled_s, subtitle_s) = if let Some(s) = &self.summary {
            let mut enabled: Vec<String> = Vec::new();
            enabled.extend(s.shortcuts.iter().cloned());
            enabled.extend(
                s.integrations
                    .iter()
                    .filter(|item| item.as_str() != "Apps & Features")
                    .cloned(),
            );
            let enabled_str = if enabled.is_empty() {
                "Application files only".to_string()
            } else {
                enabled.join(", ")
            };
            let sz = if s.total_bytes > 0 {
                format_bytes(s.total_bytes)
            } else {
                format!("{} files", s.files_installed)
            };
            let sub = if s.total_bytes > 0 {
                format!("{} files installed  \u{00B7}  {}", s.files_installed, format_bytes(s.total_bytes))
            } else {
                format!("{} files installed", s.files_installed)
            };
            (
                truncate_middle_path(&s.install_dir.to_string_lossy(), 54),
                sz,
                enabled_str,
                sub,
            )
        } else {
            (
                truncate_middle_path(&self.config.install_dir.to_string_lossy(), 54),
                format_bytes(self.required_bytes),
                self.enabled_items_summary(),
                "Installed on this PC".to_string(),
            )
        };

        div()
            .size_full()
            .px(px(24.0))
            .py(px(20.0))
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            // Clean circular green badge with crisp vector checkmark
            .child(
                div()
                    .w(px(46.0))
                    .h(px(46.0))
                    .rounded(px(999.0))
                    .bg(ca(STATUS_OK, 0x20))
                    .border_1()
                    .border_color(ca(STATUS_OK, 0x6E))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(render_check_glyph(STATUS_OK, 20.0, 2.2)),
            )
            .child(
                div()
                    .mt(px(14.0))
                    .font_family(FONT_UI)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(19.5))
                    .text_color(c(TEXT_PRIMARY))
                    .child(format!("{APP_NAME} v{APP_VERSION} is ready")),
            )
            .child(
                div()
                    .mt(px(4.0))
                    .font_family(FONT_UI)
                    .text_size(px(12.0))
                    .text_color(c(TEXT_SECONDARY))
                    .child(subtitle_s),
            )
            // Compact 3-row summary card
            .child(
                div()
                    .mt(px(22.0))
                    .w_full()
                    .bg(c(BG_CARD))
                    .border_1()
                    .border_color(c(BORDER_CARD))
                    .rounded(px(8.0))
                    .flex()
                    .flex_col()
                    .child(render_summary_row("Location", dir_s, true, true))
                    .child(render_summary_row("Size", size_s, true, true))
                    .child(render_summary_row("Enabled", enabled_s, false, false)),
            )
            // Clean inline launch checkbox (no full-width heavy box)
            .child(
                div()
                    .id("toggle-launch-finish")
                    .mt(px(16.0))
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .cursor_pointer()
                    .hover(|s| s.bg(c(BG_BTN_GHOST_HOVER)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _ev, _w, cx| {
                            this.launch_after_finish = !this.launch_after_finish;
                            cx.notify();
                        }),
                    )
                    .child(render_checkbox(self.launch_after_finish))
                    .child(
                        div()
                            .font_family(FONT_UI)
                            .font_weight(FontWeight::MEDIUM)
                            .text_size(px(12.0))
                            .text_color(c(TEXT_BODY))
                            .child("Launch Void-Reverse"),
                    ),
            )
            .children(self.complete_error.as_ref().map(|err| {
                div()
                    .mt(px(10.0))
                    .w_full()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(ca(STATUS_ERR, 0x18))
                    .border_1()
                    .border_color(ca(STATUS_ERR, 0x58))
                    .font_family(FONT_UI)
                    .text_size(px(10.5))
                    .text_color(c(STATUS_ERR_TEXT))
                    .child(err.clone())
            }))
    }
}

impl Render for InstallerApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.icon_applied {
            self.icon_applied = true;
            win_ops::apply_window_icon_from_resource();
        }

        let body = match self.page {
            WizardPage::Welcome => self.render_welcome_page(cx).into_any_element(),
            WizardPage::Options => self.render_options_page(window, cx).into_any_element(),
            WizardPage::Installing => self.render_installing_page(cx).into_any_element(),
            WizardPage::Complete => self.render_complete_page(cx).into_any_element(),
        };

        div()
            .id("installer-root")
            .track_focus(&self.root_focus)
            .on_key_down(cx.listener(|this, ev, window, cx| {
                this.handle_root_key(ev, window, cx);
            }))
            .size_full()
            .bg(c(BG_BASE))
            .border_1()
            .border_color(c(BORDER_WINDOW))
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(self.render_titlebar())
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(body),
            )
            .child(self.render_footer(cx))
    }
}

// =============================================================================
// Reusable Flat Controls & Vector Glyphs (zero font-glyph checkmarks or "OK")
// =============================================================================

fn render_summary_row(
    label: &'static str,
    value: String,
    mono: bool,
    divider: bool,
) -> impl IntoElement {
    div()
        .min_h(px(36.0))
        .px(px(14.0))
        .py(px(8.0))
        .when(divider, |d| d.border_b_1().border_color(c(BORDER_DIVIDER)))
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(
            div()
                .w(px(62.0))
                .flex_shrink_0()
                .font_family(FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(11.5))
                .text_color(c(TEXT_MUTED))
                .child(label),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .when(mono, |d| d.overflow_hidden().whitespace_nowrap())
                .font_family(if mono { FONT_MONO } else { FONT_UI })
                .text_size(px(if mono { 11.0 } else { 11.5 }))
                .line_height(px(15.0))
                .text_color(c(if mono { TEXT_BODY } else { TEXT_SECONDARY }))
                .child(value),
        )
}

#[allow(clippy::too_many_arguments)]
fn render_option_row(
    id: &'static str,
    height_px: f32,
    divider: bool,
    checked: bool,
    label: &'static str,
    hint: &'static str,
    hint_mono: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(height_px))
        .px(px(12.0))
        .when(divider, |d| d.border_b_1().border_color(c(BORDER_DIVIDER)))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .cursor_pointer()
        .hover(|s| s.bg(c(BG_CARD_HOVER)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .min_w_0()
                .child(render_checkbox(checked))
                .child(
                    div()
                        .font_family(FONT_UI)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(12.0))
                        .text_color(c(if checked { TEXT_BODY } else { TEXT_SECONDARY }))
                        .whitespace_nowrap()
                        .child(label),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .font_family(if hint_mono { FONT_MONO } else { FONT_UI })
                .text_size(px(if hint_mono { 10.0 } else { 10.5 }))
                .text_color(c(TEXT_MUTED))
                .whitespace_nowrap()
                .child(hint),
        )
}

fn render_checkbox(checked: bool) -> impl IntoElement {
    div()
        .w(px(15.0))
        .h(px(15.0))
        .flex_shrink_0()
        .rounded(px(4.0))
        .bg(c(if checked { BLUE_PRIMARY } else { BG_INPUT }))
        .border_1()
        .border_color(if checked {
            ca(BLUE_RIM, 0x55)
        } else {
            c(BORDER_CHECK_OFF)
        })
        .flex()
        .items_center()
        .justify_center()
        .when(checked, |d| d.child(render_check_glyph(0xFFFFFF, 9.5, 1.55)))
}

fn render_primary_btn(
    id: &'static str,
    label: &'static str,
    with_arrow: bool,
    enabled: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> gpui::AnyElement {
    let mut el = div()
        .id(id)
        .h(px(32.0))
        .px(px(15.0))
        .rounded(px(6.0))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .font_family(FONT_UI)
        .font_weight(FontWeight::SEMIBOLD)
        .text_size(px(12.0))
        .whitespace_nowrap()
        .bg(if enabled {
            c(BLUE_PRIMARY)
        } else {
            c(0x1C212B)
        })
        .border_1()
        .border_color(if enabled {
            ca(BLUE_RIM, 0x5A)
        } else {
            c(0x272C36)
        })
        .text_color(c(if enabled { 0xFFFFFF } else { TEXT_MUTED }));

    if enabled {
        el = el
            .cursor_pointer()
            .hover(|s| s.bg(c(BLUE_HOVER)))
            .on_mouse_down(MouseButton::Left, on_click);
    }

    el = el.child(label);
    if with_arrow {
        el = el.child(render_arrow_right_glyph(if enabled {
            0xFFFFFF
        } else {
            TEXT_MUTED
        }));
    }
    el.into_any_element()
}

fn render_secondary_btn(
    id: &'static str,
    label: &'static str,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(32.0))
        .px(px(13.0))
        .flex_shrink_0()
        .rounded(px(6.0))
        .bg(c(BG_BTN_SEC))
        .border_1()
        .border_color(c(BORDER_BTN_SEC))
        .flex()
        .items_center()
        .justify_center()
        .font_family(FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(12.0))
        .text_color(c(TEXT_BODY))
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|s| s.bg(c(BG_BTN_SEC_HOVER)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}

fn render_ghost_btn(
    id: &'static str,
    label: &'static str,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(32.0))
        .px(px(10.0))
        .ml(px(-10.0))
        .flex_shrink_0()
        .rounded(px(6.0))
        .flex()
        .items_center()
        .justify_center()
        .font_family(FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(12.0))
        .text_color(c(TEXT_SECONDARY))
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|s| s.bg(c(BG_BTN_GHOST_HOVER)).text_color(c(TEXT_PRIMARY)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}

fn render_check_glyph(color_hex: u32, size_px: f32, stroke_px: f32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut p = PathBuilder::stroke(px(stroke_px));
            p.move_to(point(px(x0 + w * 0.16), px(y0 + h * 0.54)));
            p.line_to(point(px(x0 + w * 0.41), px(y0 + h * 0.78)));
            p.line_to(point(px(x0 + w * 0.85), px(y0 + h * 0.24)));
            if let Ok(path) = p.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
    .flex_shrink_0()
}

fn render_arrow_right_glyph(color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let mid_y = y0 + h * 0.5;

            let mut shaft = PathBuilder::stroke(px(1.4));
            shaft.move_to(point(px(x0 + 1.0), px(mid_y)));
            shaft.line_to(point(px(x0 + w - 1.5), px(mid_y)));
            if let Ok(path) = shaft.build() {
                window.paint_path(path, col);
            }

            let mut head = PathBuilder::stroke(px(1.4));
            head.move_to(point(px(x0 + w - 4.7), px(mid_y - 3.1)));
            head.line_to(point(px(x0 + w - 1.3), px(mid_y)));
            head.line_to(point(px(x0 + w - 4.7), px(mid_y + 3.1)));
            if let Ok(path) = head.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(11.0))
    .h(px(10.0))
    .flex_shrink_0()
}

fn render_chevron_glyph(down: bool, color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let mut p = PathBuilder::stroke(px(1.3));
            if down {
                p.move_to(point(px(x0 + w * 0.2), px(y0 + h * 0.35)));
                p.line_to(point(px(x0 + w * 0.5), px(y0 + h * 0.68)));
                p.line_to(point(px(x0 + w * 0.8), px(y0 + h * 0.35)));
            } else {
                p.move_to(point(px(x0 + w * 0.35), px(y0 + h * 0.2)));
                p.line_to(point(px(x0 + w * 0.68), px(y0 + h * 0.5)));
                p.line_to(point(px(x0 + w * 0.35), px(y0 + h * 0.8)));
            }
            if let Ok(path) = p.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(10.0))
    .h(px(10.0))
    .flex_shrink_0()
}

fn render_warning_glyph(color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut tri = PathBuilder::stroke(px(1.25));
            tri.move_to(point(px(x0 + w * 0.5), px(y0 + h * 0.12)));
            tri.line_to(point(px(x0 + w * 0.90), px(y0 + h * 0.86)));
            tri.line_to(point(px(x0 + w * 0.10), px(y0 + h * 0.86)));
            tri.line_to(point(px(x0 + w * 0.5), px(y0 + h * 0.12)));
            if let Ok(path) = tri.build() {
                window.paint_path(path, col);
            }

            let mut stem = PathBuilder::stroke(px(1.3));
            stem.move_to(point(px(x0 + w * 0.5), px(y0 + h * 0.40)));
            stem.line_to(point(px(x0 + w * 0.5), px(y0 + h * 0.63)));
            if let Ok(path) = stem.build() {
                window.paint_path(path, col);
            }

            let mut dot = PathBuilder::stroke(px(1.5));
            dot.move_to(point(px(x0 + w * 0.5), px(y0 + h * 0.72)));
            dot.line_to(point(px(x0 + w * 0.5), px(y0 + h * 0.76)));
            if let Ok(path) = dot.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(14.0))
    .h(px(14.0))
    .flex_shrink_0()
}

fn render_close_glyph(color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut p1 = PathBuilder::stroke(px(1.15));
            p1.move_to(point(px(x0 + 0.5), px(y0 + 0.5)));
            p1.line_to(point(px(x0 + w - 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p1.build() {
                window.paint_path(path, col);
            }

            let mut p2 = PathBuilder::stroke(px(1.15));
            p2.move_to(point(px(x0 + w - 0.5), px(y0 + 0.5)));
            p2.line_to(point(px(x0 + 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p2.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(9.5))
    .h(px(9.5))
}

fn main() {
    let cli = parse_cli_args();
    if cli.silent {
        win_ops::attach_parent_console();
    }
    install_crash_handlers(cli.silent);

    if cli.silent {
        let existing = detect_existing_install();
        let cfg = build_config_from_cli(&cli, &existing);
        println!(
            "Void-Reverse Setup v{APP_VERSION} (silent) -> {}",
            cfg.install_dir.display()
        );
        match execute_install(PAYLOAD_BUNDLE, &cfg, |ev| match ev {
            InstallEvent::Log { ok, message } => {
                if ok {
                    println!("[OK] {message}");
                } else {
                    eprintln!("[ERR] {message}");
                }
            }
            InstallEvent::Failed(err) => eprintln!("[ERR] {err}"),
            _ => {}
        }) {
            Ok(summary) => {
                println!(
                    "DONE: installed {} files ({}) to {}",
                    summary.files_installed,
                    format_bytes(summary.total_bytes),
                    summary.install_dir.display()
                );
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("FAILED: {e:#}");
                std::process::exit(1);
            }
        }
    }

    Application::new().run(move |cx: &mut App| {
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let (w, h) = cli.window_size.unwrap_or((DEFAULT_WIDTH, DEFAULT_HEIGHT));
        let bounds = Bounds::centered(None, size(px(w), px(h)), cx);
        let init_cli = cli.clone();

        if let Ok(handle) = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(500.0), px(440.0))),
                is_movable: true,
                is_resizable: false,
                is_minimizable: true,
                titlebar: Some(TitlebarOptions {
                    title: Some(format!("{APP_NAME} Setup").into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                ..Default::default()
            },
            move |window, cx| {
                let view = cx.new(|cx| InstallerApp::new(init_cli.clone(), cx));
                let focus = view.read(cx).root_focus.clone();
                focus.focus(window);
                view
            },
        ) {
            let _ = handle;
            cx.activate(true);
        }
    });
}
