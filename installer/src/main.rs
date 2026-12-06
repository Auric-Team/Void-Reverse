#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crossbeam_channel::{Receiver, unbounded};
use gpui::{
    App, Application, Bounds, ClipboardItem, Context, FocusHandle, Image, ImageFormat, ImageSource,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, ParentElement, PathBuilder, Render,
    Rgba, Styled, TitlebarOptions, Window, WindowBounds, WindowControlArea, WindowOptions, canvas,
    div, img, point, prelude::*, px, rgb, rgba, size,
};
use void_reverse_installer::bundle::{APP_NAME, APP_VERSION, format_bytes, read_manifest};
use void_reverse_installer::crash_guard::install_crash_handlers;
use void_reverse_installer::engine::{InstallEvent, InstallSummary, execute_install};
use void_reverse_installer::win_ops::{
    self, ExistingInstall, InstallConfig, available_disk_space, default_install_dir,
    detect_existing_install, probe_dir_writable,
};

static PAYLOAD_BUNDLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bundle.vpkg"));
static APP_ICON_PNG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.png"));

// Carbon Graphite pro desktop palette (matching Void-Reverse workstation)
const FONT_UI: &str = "Segoe UI";
const FONT_MONO: &str = "Consolas";

const BG_TITLEBAR: u32 = 0x0D0E11;
const BG_BASE: u32 = 0x111215;
const BG_RAIL: u32 = 0x14161B;
const BG_SURFACE: u32 = 0x16181D;
const BG_ELEVATED: u32 = 0x20232A;
const BG_HOVER: u32 = 0x262A33;
const BG_INPUT: u32 = 0x0D0E11;
const BORDER: u32 = 0x2A2E38;
const BORDER_SUBTLE: u32 = 0x1F222A;
const TEXT_PRIMARY: u32 = 0xDCDEE4;
const TEXT_SECONDARY: u32 = 0x959CA9;
const TEXT_MUTED: u32 = 0x616876;
const ACCENT: u32 = 0x6BA4DC;
const ACCENT_BG: u32 = 0x1F3B58;
const ACCENT_BG_HOVER: u32 = 0x284B6E;
const STATUS_OK: u32 = 0x6EAA82;
const STATUS_WARN: u32 = 0xD4A259;
const STATUS_ERR: u32 = 0xCF6A6A;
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

#[derive(Debug, Clone)]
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
    window_size: Option<(f32, f32)>,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            silent: false,
            dir: None,
            no_desktop: false,
            no_startmenu: false,
            no_assoc: false,
            no_context_menu: false,
            no_path: false,
            no_registry: false,
            preview_page: None,
            window_size: None,
        }
    }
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
            "--page" => {
                if let Some(p) = args.next() {
                    cli.preview_page = match p.to_ascii_lowercase().as_str() {
                        "welcome" => Some(WizardPage::Welcome),
                        "options" | "dest" | "destination" => Some(WizardPage::Options),
                        "installing" | "progress" => Some(WizardPage::Installing),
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
                    cli.window_size = Some((w.clamp(640.0, 1280.0), h.clamp(460.0, 900.0)));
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

struct InstallerApp {
    page: WizardPage,
    config: InstallConfig,
    existing: Option<ExistingInstall>,
    required_bytes: u64,
    payload_file_count: usize,
    dir_text: String,
    dir_cursor: usize,
    dir_focused: bool,
    disk_free_bytes: Option<u64>,
    dir_writable_err: Option<String>,
    progress: f32,
    progress_headline: String,
    log_lines: Vec<(bool, String)>,
    install_error: Option<String>,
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

        let (required_bytes, payload_file_count) = match read_manifest(PAYLOAD_BUNDLE) {
            Ok((m, _)) if m.total_uncompressed > 0 => (m.total_uncompressed, m.files.len()),
            _ => (42 * 1024 * 1024, 4),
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
            dir_focused: false,
            disk_free_bytes,
            dir_writable_err,
            progress: 0.0,
            progress_headline: "Waiting to begin installation...".to_string(),
            log_lines: Vec::new(),
            install_error: None,
            summary: None,
            launch_after_finish: true,
            rx: None,
            root_focus: cx.focus_handle(),
            dir_focus: cx.focus_handle(),
            icon_img,
            icon_applied: false,
        };

        // Populate deterministic preview states when launched with `--page installing|complete`
        match cli.preview_page {
            Some(WizardPage::Installing) => {
                app.progress = 0.68;
                app.progress_headline = "Extracting void-reverse.exe (28.1 MB / 41.4 MB)".to_string();
                app.log_lines = vec![
                    (
                        true,
                        format!("Prepared target directory {}", app.config.install_dir.display()),
                    ),
                    (
                        true,
                        "Verified app.ico (54.2 KB, sha256 9f3c2a18b4e1...)".to_string(),
                    ),
                    (
                        true,
                        "Verified uninstall.exe (318.4 KB, sha256 4d8e1c90a7f2...)".to_string(),
                    ),
                    (
                        true,
                        "Verified README.md (6.8 KB, sha256 b120f54e91c8...)".to_string(),
                    ),
                    (
                        true,
                        "Streaming void-reverse.exe with SHA-256 verification...".to_string(),
                    ),
                ];
            }
            Some(WizardPage::Complete) => {
                app.progress = 1.0;
                app.progress_headline = "Installation complete.".to_string();
                app.summary = Some(InstallSummary {
                    install_dir: app.config.install_dir.clone(),
                    files_installed: app.payload_file_count,
                    total_bytes: app.required_bytes,
                    shortcuts: vec!["Start Menu".to_string(), "Desktop".to_string()],
                    integrations: vec![
                        "Apps & Features".to_string(),
                        ".vrev/.voidproj".to_string(),
                        "Context Menu".to_string(),
                        "PATH".to_string(),
                    ],
                });
            }
            _ => {}
        }

        app
    }

    fn sync_dir_metadata(&mut self) {
        let p = PathBuf::from(self.dir_text.trim().trim_matches('"'));
        self.config.install_dir = p.clone();
        self.disk_free_bytes = available_disk_space(&p).map(|(a, _)| a);
        self.dir_writable_err = probe_dir_writable(&p).err();
    }

    fn start_install(&mut self, cx: &mut Context<Self>) {
        self.sync_dir_metadata();
        if let Some(err) = self.dir_writable_err.clone() {
            self.install_error = Some(err);
            self.page = WizardPage::Options;
            cx.notify();
            return;
        }
        self.page = WizardPage::Installing;
        self.progress = 0.02;
        self.progress_headline = "Starting installation...".to_string();
        self.log_lines.clear();
        self.install_error = None;
        self.summary = None;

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
                    .timer(Duration::from_millis(40))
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
                    self.install_error = Some(err);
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

    fn browse_install_dir(&mut self, cx: &mut Context<Self>) {
        let mut dialog = rfd::FileDialog::new().set_title("Select Void-Reverse Install Folder");
        if self.config.install_dir.exists() {
            dialog = dialog.set_directory(&self.config.install_dir);
        } else if let Some(parent) = self.config.install_dir.parent()
            && parent.exists()
        {
            dialog = dialog.set_directory(parent);
        }
        if let Some(mut picked) = dialog.pick_folder() {
            // Append Void-Reverse subfolder if user chose a broad directory (e.g., D:\Tools)
            let leaf = picked
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if leaf != "void-reverse" {
                picked = picked.join("Void-Reverse");
            }
            self.dir_text = picked.to_string_lossy().into_owned();
            self.dir_cursor = self.dir_text.len();
            self.sync_dir_metadata();
            self.install_error = None;
            cx.notify();
        }
    }

    fn handle_dir_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<Self>) {
        if self.page != WizardPage::Options || !self.dir_focused {
            return;
        }
        if self.dir_cursor > self.dir_text.len() {
            self.dir_cursor = self.dir_text.len();
        }
        let ks = &ev.keystroke;
        let key = ks.key.as_str();

        if ks.modifiers.control {
            match key {
                "v" | "V" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        let clean: String = text
                            .chars()
                            .filter(|ch| *ch != '\r' && *ch != '\n')
                            .collect();
                        self.dir_text.insert_str(self.dir_cursor, &clean);
                        self.dir_cursor += clean.len();
                        self.sync_dir_metadata();
                        cx.notify();
                    }
                    return;
                }
                "c" | "C" => {
                    cx.write_to_clipboard(ClipboardItem::new_string(self.dir_text.clone()));
                    return;
                }
                "a" | "A" => {
                    self.dir_cursor = self.dir_text.len();
                    cx.notify();
                    return;
                }
                _ => return,
            }
        }

        match key {
            "backspace" => {
                if self.dir_cursor > 0 {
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
                if self.dir_cursor < self.dir_text.len() {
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
                if self.dir_cursor > 0 {
                    let mut prev = self.dir_cursor - 1;
                    while prev > 0 && !self.dir_text.is_char_boundary(prev) {
                        prev -= 1;
                    }
                    self.dir_cursor = prev;
                    cx.notify();
                }
            }
            "right" => {
                if self.dir_cursor < self.dir_text.len() {
                    let mut next = self.dir_cursor + 1;
                    while next < self.dir_text.len() && !self.dir_text.is_char_boundary(next) {
                        next += 1;
                    }
                    self.dir_cursor = next;
                    cx.notify();
                }
            }
            "home" => {
                self.dir_cursor = 0;
                cx.notify();
            }
            "end" => {
                self.dir_cursor = self.dir_text.len();
                cx.notify();
            }
            _ => {
                if let Some(ch_str) = &ks.key_char
                    && !ks.modifiers.alt
                    && !ks.modifiers.platform
                    && !ch_str.chars().any(|ch| ch.is_control())
                {
                    self.dir_text.insert_str(self.dir_cursor, ch_str);
                    self.dir_cursor += ch_str.len();
                    self.sync_dir_metadata();
                    cx.notify();
                }
            }
        }
    }

    fn render_titlebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("setup-titlebar")
            .h(px(32.0))
            .w_full()
            .flex_shrink_0()
            .bg(c(BG_TITLEBAR))
            .border_b_1()
            .border_color(c(BORDER_SUBTLE))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .id("setup-titlebar-drag")
                    .window_control_area(WindowControlArea::Drag)
                    .flex_1()
                    .h_full()
                    .pl(px(12.0))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        img(ImageSource::Image(self.icon_img.clone()))
                            .w(px(16.0))
                            .h(px(16.0))
                            .rounded(px(3.0)),
                    )
                    .child(
                        div()
                            .font_family(FONT_UI)
                            .text_size(px(11.5))
                            .text_color(c(TEXT_PRIMARY))
                            .child("Void-Reverse Setup"),
                    )
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(10.0))
                            .text_color(c(TEXT_MUTED))
                            .child(format!("v{APP_VERSION} · x64")),
                    ),
            )
            .child(
                div()
                    .h_full()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .id("btn-win-min")
                            .window_control_area(WindowControlArea::Min)
                            .w(px(42.0))
                            .h_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .hover(|s| s.bg(c(BG_HOVER)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|_this, _ev, window, _cx| {
                                    window.minimize_window();
                                }),
                            )
                            .child(div().w(px(10.0)).h(px(1.0)).bg(c(TEXT_SECONDARY))),
                    )
                    .child(
                        div()
                            .id("btn-win-close")
                            .window_control_area(WindowControlArea::Close)
                            .w(px(42.0))
                            .h_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .hover(|s| s.bg(c(CLOSE_HOVER)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|_this, _ev, _window, cx| {
                                    cx.quit();
                                }),
                            )
                            .child(
                                canvas(
                                    |_bounds, _w, _cx| {},
                                    |bounds, _, window, _cx| {
                                        let cx_p = f32::from(bounds.origin.x)
                                            + f32::from(bounds.size.width) * 0.5;
                                        let cy_p = f32::from(bounds.origin.y)
                                            + f32::from(bounds.size.height) * 0.5;
                                        let r = 4.5f32;
                                        let mut p1 = PathBuilder::stroke(px(1.1));
                                        p1.move_to(point(px(cx_p - r), px(cy_p - r)));
                                        p1.line_to(point(px(cx_p + r), px(cy_p + r)));
                                        if let Ok(path) = p1.build() {
                                            window.paint_path(path, c(TEXT_PRIMARY));
                                        }
                                        let mut p2 = PathBuilder::stroke(px(1.1));
                                        p2.move_to(point(px(cx_p + r), px(cy_p - r)));
                                        p2.line_to(point(px(cx_p - r), px(cy_p + r)));
                                        if let Ok(path) = p2.build() {
                                            window.paint_path(path, c(TEXT_PRIMARY));
                                        }
                                    },
                                )
                                .w(px(12.0))
                                .h(px(12.0)),
                            ),
                    ),
            )
    }

    fn render_step_rail(&self) -> impl IntoElement {
        let steps = [
            (0, "01", "Welcome"),
            (1, "02", "Destination"),
            (2, "03", "Installing"),
            (3, "04", "Complete"),
        ];
        let active_idx = self.page.index();

        div()
            .w(px(172.0))
            .h_full()
            .flex_shrink_0()
            .bg(c(BG_RAIL))
            .border_r_1()
            .border_color(c(BORDER_SUBTLE))
            .flex()
            .flex_col()
            .justify_between()
            .p(px(16.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(20.0))
                    // Brand header
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .pb(px(14.0))
                            .border_b_1()
                            .border_color(c(BORDER_SUBTLE))
                            .child(
                                img(ImageSource::Image(self.icon_img.clone()))
                                    .w(px(36.0))
                                    .h(px(36.0))
                                    .rounded(px(7.0))
                                    .flex_shrink_0(),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .font_family(FONT_MONO)
                                            .text_size(px(11.5))
                                            .text_color(c(TEXT_PRIMARY))
                                            .whitespace_nowrap()
                                            .child("VOID-REVERSE"),
                                    )
                                    .child(
                                        div()
                                            .font_family(FONT_MONO)
                                            .text_size(px(10.0))
                                            .text_color(c(TEXT_MUTED))
                                            .child(format!("v{APP_VERSION} · x64")),
                                    ),
                            ),
                    )
                    // Stepper list
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .children(steps.into_iter().map(|(idx, num, label)| {
                                let is_cur = idx == active_idx;
                                let is_done = idx < active_idx
                                    || (self.page == WizardPage::Complete && idx == 3);
                                let bar_col = if is_cur {
                                    c(ACCENT)
                                } else if is_done {
                                    c(STATUS_OK)
                                } else {
                                    ca(BORDER, 0)
                                };
                                let num_col = if is_cur {
                                    c(ACCENT)
                                } else if is_done {
                                    c(STATUS_OK)
                                } else {
                                    c(TEXT_MUTED)
                                };
                                let lbl_col = if is_cur {
                                    c(TEXT_PRIMARY)
                                } else if is_done {
                                    c(TEXT_SECONDARY)
                                } else {
                                    c(TEXT_MUTED)
                                };
                                div()
                                    .h(px(30.0))
                                    .w_full()
                                    .px(px(8.0))
                                    .rounded(px(2.0))
                                    .bg(if is_cur { c(BG_ELEVATED) } else { ca(BG_RAIL, 0) })
                                    .border_l_2()
                                    .border_color(bar_col)
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .font_family(FONT_MONO)
                                            .text_size(px(10.0))
                                            .text_color(num_col)
                                            .child(if is_done && !is_cur { "OK" } else { num }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(lbl_col)
                                            .child(label),
                                    )
                            })),
                    ),
            )
            .child(
                div()
                    .pt(px(12.0))
                    .border_t_1()
                    .border_color(c(BORDER_SUBTLE))
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(9.5))
                            .text_color(c(TEXT_MUTED))
                            .child("PER-USER · NO UAC"),
                    )
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(9.5))
                            .text_color(c(TEXT_MUTED))
                            .child("SHA-256 VERIFIED"),
                    ),
            )
    }

    fn render_welcome_page(&self) -> impl IntoElement {
        let specs = [
            ("DISASSEMBLER", "x86, x64, AArch64, ARM32/Thumb-2"),
            ("DECOMPILER", "Hex-Rays C, SSA opt, TypeDb"),
            ("BINARY FORMATS", "PE32/64, ELF32/64, Mach-O, Raw"),
            ("WORKSTATION", "Orthogonal CFG, Hex, SigMaker"),
        ];

        div()
            .flex_1()
            .w_full()
            .p(px(22.0))
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.0))
                    .child(
                        img(ImageSource::Image(self.icon_img.clone()))
                            .w(px(52.0))
                            .h(px(52.0))
                            .rounded(px(10.0))
                            .flex_shrink_0(),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .text_size(px(18.0))
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(format!("Install {APP_NAME}")),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(c(TEXT_SECONDARY))
                                    .child("Binary Analysis, Multi-Arch Disassembler & Decompiler Workstation"),
                            ),
                    ),
            )
            .when_some(self.existing.as_ref(), |d, ex| {
                d.child(
                    div()
                        .w_full()
                        .px(px(10.0))
                        .py(px(7.0))
                        .rounded(px(2.0))
                        .bg(ca(ACCENT, 0x18))
                        .border_1()
                        .border_color(ca(ACCENT, 0x55))
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .font_family(FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(ACCENT))
                                .child("UPGRADE"),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_size(px(11.0))
                                .text_color(c(TEXT_PRIMARY))
                                .child(format!(
                                    "Existing v{} found at {}",
                                    ex.version, ex.install_dir
                                )),
                        ),
                )
            })
            // 2x2 technical capability grid
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .gap(px(6.0))
                            .child(spec_card(specs[0].0, specs[0].1))
                            .child(spec_card(specs[1].0, specs[1].1)),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .gap(px(6.0))
                            .child(spec_card(specs[2].0, specs[2].1))
                            .child(spec_card(specs[3].0, specs[3].1)),
                    ),
            )
            // Compact package summary table
            .child(
                div()
                    .w_full()
                    .rounded(px(2.0))
                    .bg(c(BG_SURFACE))
                    .border_1()
                    .border_color(c(BORDER_SUBTLE))
                    .px(px(12.0))
                    .py(px(9.0))
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(meta_row("Version", &format!("{APP_VERSION} (Windows x64)")))
                    .child(meta_row(
                        "Disk Required",
                        &format!(
                            "{} ({} files, SHA-256 verified)",
                            format_bytes(self.required_bytes),
                            self.payload_file_count
                        ),
                    ))
                    .child(meta_row(
                        "Destination",
                        &self.config.install_dir.to_string_lossy(),
                    )),
            )
    }

    fn render_options_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let free_str = self
            .disk_free_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "N/A".to_string());
        let space_ok = self
            .disk_free_bytes
            .map_or(true, |avail| avail > self.required_bytes + 8 * 1024 * 1024);

        let before = &self.dir_text[..self.dir_cursor.min(self.dir_text.len())];
        let after = &self.dir_text[self.dir_cursor.min(self.dir_text.len())..];

        div()
            .flex_1()
            .w_full()
            .p(px(20.0))
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .text_size(px(16.0))
                            .text_color(c(TEXT_PRIMARY))
                            .child("Destination & System Integration"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(c(TEXT_SECONDARY))
                            .child("Select where Void-Reverse will be installed and configure Windows integrations."),
                    ),
            )
            // Directory selector
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(10.0))
                            .text_color(c(TEXT_MUTED))
                            .child("INSTALL DIRECTORY"),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("dir-input-box")
                                    .track_focus(&self.dir_focus)
                                    .flex_1()
                                    .min_w_0()
                                    .h(px(30.0))
                                    .px(px(9.0))
                                    .rounded(px(2.0))
                                    .bg(c(BG_INPUT))
                                    .border_1()
                                    .border_color(if self.dir_focused {
                                        c(ACCENT)
                                    } else if self.dir_writable_err.is_some() {
                                        c(STATUS_WARN)
                                    } else {
                                        c(BORDER)
                                    })
                                    .flex()
                                    .items_center()
                                    .overflow_hidden()
                                    .cursor_text()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, window, cx| {
                                            this.dir_focused = true;
                                            this.dir_focus.focus(window);
                                            cx.notify();
                                        }),
                                    )
                                    .on_key_down(cx.listener(|this, ev, _w, cx| {
                                        this.handle_dir_key(ev, cx);
                                    }))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .font_family(FONT_MONO)
                                            .text_size(px(11.5))
                                            .text_color(c(TEXT_PRIMARY))
                                            .whitespace_nowrap()
                                            .child(before.to_string())
                                            .when(self.dir_focused, |d| {
                                                d.child(
                                                    div()
                                                        .w(px(1.5))
                                                        .h(px(14.0))
                                                        .bg(c(ACCENT)),
                                                )
                                            })
                                            .child(after.to_string()),
                                    ),
                            )
                            .child(
                                div()
                                    .id("btn-browse-dir")
                                    .h(px(30.0))
                                    .px(px(12.0))
                                    .flex_shrink_0()
                                    .rounded(px(2.0))
                                    .bg(c(BG_ELEVATED))
                                    .border_1()
                                    .border_color(c(BORDER))
                                    .flex()
                                    .items_center()
                                    .text_size(px(11.5))
                                    .text_color(c(TEXT_PRIMARY))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(c(BG_HOVER)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.dir_focused = false;
                                            this.browse_install_dir(cx);
                                        }),
                                    )
                                    .child("Browse..."),
                            ),
                    )
                    // Disk space & writable status
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_family(FONT_MONO)
                                    .text_size(px(10.0))
                                    .text_color(if space_ok {
                                        c(TEXT_SECONDARY)
                                    } else {
                                        c(STATUS_ERR)
                                    })
                                    .child(format!(
                                        "Required: {}  ·  Available: {}",
                                        format_bytes(self.required_bytes),
                                        free_str
                                    )),
                            )
                            .child(
                                div()
                                    .font_family(FONT_MONO)
                                    .text_size(px(10.0))
                                    .text_color(if self.dir_writable_err.is_none() {
                                        c(STATUS_OK)
                                    } else {
                                        c(STATUS_WARN)
                                    })
                                    .child(if self.dir_writable_err.is_none() {
                                        "Writable: OK"
                                    } else {
                                        "Requires Elevation"
                                    }),
                            ),
                    )
                    .when_some(self.dir_writable_err.as_ref(), |d, err| {
                        d.child(
                            div()
                                .w_full()
                                .px(px(8.0))
                                .py(px(4.0))
                                .rounded(px(2.0))
                                .bg(ca(STATUS_WARN, 0x1A))
                                .border_1()
                                .border_color(ca(STATUS_WARN, 0x55))
                                .text_size(px(10.5))
                                .text_color(c(STATUS_WARN))
                                .child(err.clone()),
                        )
                    }),
            )
            // Integration options checkboxes
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(10.0))
                            .text_color(c(TEXT_MUTED))
                            .mb(px(2.0))
                            .child("INTEGRATION OPTIONS"),
                    )
                    .child(checkbox_row(
                        "opt-startmenu",
                        self.config.create_start_menu,
                        "Start Menu shortcuts",
                        "Programs \\ Void-Reverse",
                        cx.listener(|this, _ev, _w, cx| {
                            this.config.create_start_menu = !this.config.create_start_menu;
                            cx.notify();
                        }),
                    ))
                    .child(checkbox_row(
                        "opt-desktop",
                        self.config.create_desktop_shortcut,
                        "Desktop shortcut",
                        "Void-Reverse.lnk",
                        cx.listener(|this, _ev, _w, cx| {
                            this.config.create_desktop_shortcut =
                                !this.config.create_desktop_shortcut;
                            cx.notify();
                        }),
                    ))
                    .child(checkbox_row(
                        "opt-assoc",
                        self.config.associate_vrev,
                        "Associate .vrev & .voidproj files",
                        "Open projects directly",
                        cx.listener(|this, _ev, _w, cx| {
                            this.config.associate_vrev = !this.config.associate_vrev;
                            cx.notify();
                        }),
                    ))
                    .child(checkbox_row(
                        "opt-ctxmenu",
                        self.config.add_context_menu,
                        "Explorer 'Open with Void-Reverse'",
                        ".exe .dll .so .sys .elf .dylib",
                        cx.listener(|this, _ev, _w, cx| {
                            this.config.add_context_menu = !this.config.add_context_menu;
                            cx.notify();
                        }),
                    ))
                    .child(checkbox_row(
                        "opt-path",
                        self.config.add_to_path,
                        "Add install directory to User PATH",
                        "Terminal CLI access",
                        cx.listener(|this, _ev, _w, cx| {
                            this.config.add_to_path = !this.config.add_to_path;
                            cx.notify();
                        }),
                    )),
            )
    }

    fn render_installing_page(&self) -> impl IntoElement {
        let pct_int = (self.progress * 100.0).round() as u32;
        let has_err = self.install_error.is_some();
        let fill_color = if has_err {
            c(STATUS_ERR)
        } else if pct_int >= 100 {
            c(STATUS_OK)
        } else {
            c(ACCENT)
        };

        // Show last 11 log lines so log box never overflows
        let start = self.log_lines.len().saturating_sub(11);
        let visible_logs = &self.log_lines[start..];

        div()
            .flex_1()
            .w_full()
            .p(px(22.0))
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .text_size(px(16.0))
                            .text_color(if has_err {
                                c(STATUS_ERR)
                            } else {
                                c(TEXT_PRIMARY)
                            })
                            .child(if has_err {
                                "Installation Failed"
                            } else {
                                "Installing Void-Reverse..."
                            }),
                    )
                    .child(
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(TEXT_MUTED))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .child(self.config.install_dir.to_string_lossy().into_owned()),
                    ),
            )
            // Progress bar & readout
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_size(px(11.5))
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(self.progress_headline.clone()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(FONT_MONO)
                                    .text_size(px(11.5))
                                    .text_color(fill_color)
                                    .child(format!("{pct_int}%")),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(6.0))
                            .rounded(px(2.0))
                            .bg(c(BG_ELEVATED))
                            .overflow_hidden()
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui::relative(self.progress.clamp(0.01, 1.0)))
                                    .bg(fill_color),
                            ),
                    ),
            )
            // Live technical install log
            .child(
                div()
                    .w_full()
                    .h(px(210.0))
                    .rounded(px(2.0))
                    .bg(c(BG_INPUT))
                    .border_1()
                    .border_color(c(BORDER_SUBTLE))
                    .p(px(10.0))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .children(visible_logs.iter().map(|(ok, msg)| {
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(FONT_MONO)
                                    .text_size(px(10.0))
                                    .text_color(if *ok { c(STATUS_OK) } else { c(STATUS_ERR) })
                                    .child(if *ok { "[OK]" } else { "[ERR]" }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .font_family(FONT_MONO)
                                    .text_size(px(10.0))
                                    .text_color(if *ok {
                                        c(TEXT_SECONDARY)
                                    } else {
                                        c(STATUS_ERR)
                                    })
                                    .child(msg.clone()),
                            )
                    })),
            )
            .when_some(self.install_error.as_ref(), |d, err| {
                d.child(
                    div()
                        .w_full()
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(2.0))
                        .bg(ca(STATUS_ERR, 0x1A))
                        .border_1()
                        .border_color(ca(STATUS_ERR, 0x66))
                        .text_size(px(11.0))
                        .text_color(c(STATUS_ERR))
                        .child(err.clone()),
                )
            })
    }

    fn render_complete_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dir_str = self
            .summary
            .as_ref()
            .map(|s| s.install_dir.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.config.install_dir.to_string_lossy().into_owned());
        let files_str = self
            .summary
            .as_ref()
            .map(|s| {
                format!(
                    "{} files ({}, SHA-256 verified)",
                    s.files_installed,
                    format_bytes(s.total_bytes)
                )
            })
            .unwrap_or_else(|| "Verified".to_string());
        let shortcuts_str = self
            .summary
            .as_ref()
            .map(|s| {
                if s.shortcuts.is_empty() {
                    "None".to_string()
                } else {
                    s.shortcuts.join(", ")
                }
            })
            .unwrap_or_else(|| "Start Menu, Desktop".to_string());
        let integ_str = self
            .summary
            .as_ref()
            .map(|s| {
                if s.integrations.is_empty() {
                    "Portable only".to_string()
                } else {
                    s.integrations.join(" · ")
                }
            })
            .unwrap_or_else(|| "Apps & Features".to_string());

        div()
            .flex_1()
            .w_full()
            .p(px(22.0))
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.0))
                    .child(
                        div()
                            .w(px(36.0))
                            .h(px(36.0))
                            .rounded(px(4.0))
                            .bg(ca(STATUS_OK, 0x1E))
                            .border_1()
                            .border_color(ca(STATUS_OK, 0x77))
                            .flex()
                            .items_center()
                            .justify_center()
                            .font_family(FONT_MONO)
                            .text_size(px(14.0))
                            .text_color(c(STATUS_OK))
                            .child("OK"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(17.0))
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(format!("{APP_NAME} v{APP_VERSION} Installed")),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(c(TEXT_SECONDARY))
                                    .child("Setup completed cleanly with zero integrity errors."),
                            ),
                    ),
            )
            // Summary table
            .child(
                div()
                    .w_full()
                    .rounded(px(2.0))
                    .bg(c(BG_SURFACE))
                    .border_1()
                    .border_color(c(BORDER_SUBTLE))
                    .p(px(12.0))
                    .flex()
                    .flex_col()
                    .gap(px(7.0))
                    .child(meta_row("Installed To", &dir_str))
                    .child(meta_row("Payload", &files_str))
                    .child(meta_row("Shortcuts", &shortcuts_str))
                    .child(meta_row("Integrations", &integ_str))
                    .child(meta_row("Uninstaller", &format!("{dir_str}\\uninstall.exe"))),
            )
            // Launch checkbox
            .child(checkbox_row(
                "opt-launch-now",
                self.launch_after_finish,
                "Launch Void-Reverse now",
                "Open workstation on Finish",
                cx.listener(|this, _ev, _w, cx| {
                    this.launch_after_finish = !this.launch_after_finish;
                    cx.notify();
                }),
            ))
    }

    fn render_footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let can_install = self.dir_writable_err.is_none();
        let is_running = self.page == WizardPage::Installing && self.install_error.is_none();

        div()
            .h(px(52.0))
            .w_full()
            .flex_shrink_0()
            .bg(c(BG_RAIL))
            .border_t_1()
            .border_color(c(BORDER_SUBTLE))
            .px(px(20.0))
            .flex()
            .items_center()
            .justify_between()
            .child(match self.page {
                WizardPage::Welcome => secondary_btn(
                    "btn-cancel",
                    "Cancel",
                    cx.listener(|_this, _ev, _w, cx| cx.quit()),
                ),
                WizardPage::Options => secondary_btn(
                    "btn-back-welcome",
                    "Back",
                    cx.listener(|this, _ev, _w, cx| {
                        this.dir_focused = false;
                        this.page = WizardPage::Welcome;
                        cx.notify();
                    }),
                ),
                WizardPage::Installing => {
                    if self.install_error.is_some() {
                        secondary_btn(
                            "btn-back-options",
                            "Back to Options",
                            cx.listener(|this, _ev, _w, cx| {
                                this.install_error = None;
                                this.page = WizardPage::Options;
                                cx.notify();
                            }),
                        )
                    } else {
                        div()
                            .font_family(FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(TEXT_MUTED))
                            .child("Writing & verifying files...")
                            .into_any_element()
                    }
                }
                WizardPage::Complete => div().into_any_element(),
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .map(|row| match self.page {
                        WizardPage::Welcome => row
                            .child(secondary_btn(
                                "btn-customize",
                                "Customize...",
                                cx.listener(|this, _ev, _w, cx| {
                                    this.sync_dir_metadata();
                                    this.page = WizardPage::Options;
                                    cx.notify();
                                }),
                            ))
                            .child(primary_btn(
                                "btn-quick-install",
                                "Install Now",
                                true,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.start_install(cx);
                                }),
                            )),
                        WizardPage::Options => row.child(primary_btn(
                            "btn-run-install",
                            "Install Void-Reverse",
                            can_install,
                            cx.listener(|this, _ev, _w, cx| {
                                this.dir_focused = false;
                                this.start_install(cx);
                            }),
                        )),
                        WizardPage::Installing => {
                            if self.install_error.is_some() {
                                row.child(primary_btn(
                                    "btn-retry-install",
                                    "Retry",
                                    true,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.start_install(cx);
                                    }),
                                ))
                            } else {
                                row.child(primary_btn(
                                    "btn-installing-disabled",
                                    if is_running { "Installing..." } else { "Done" },
                                    false,
                                    cx.listener(|_this, _ev, _w, _cx| {}),
                                ))
                            }
                        }
                        WizardPage::Complete => row.child(primary_btn(
                            "btn-finish",
                            "Finish",
                            true,
                            cx.listener(|this, _ev, _w, cx| {
                                if this.launch_after_finish {
                                    let _ = win_ops::launch_installed_app(&this.config.install_dir);
                                }
                                cx.quit();
                            }),
                        )),
                    }),
            )
    }
}

impl Render for InstallerApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.icon_applied {
            self.icon_applied = true;
            win_ops::apply_window_icon_from_resource();
        }

        div()
            .id("installer-root")
            .size_full()
            .bg(c(BG_BASE))
            .text_color(c(TEXT_PRIMARY))
            .font_family(FONT_UI)
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(self.render_titlebar(cx))
            .child(
                div()
                    .track_focus(&self.root_focus)
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .child(self.render_step_rail())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .flex()
                            .flex_col()
                            .justify_between()
                            .child(match self.page {
                                WizardPage::Welcome => self.render_welcome_page().into_any_element(),
                                WizardPage::Options => {
                                    self.render_options_page(cx).into_any_element()
                                }
                                WizardPage::Installing => {
                                    self.render_installing_page().into_any_element()
                                }
                                WizardPage::Complete => {
                                    self.render_complete_page(cx).into_any_element()
                                }
                            })
                            .child(self.render_footer(cx)),
                    ),
            )
    }
}

fn spec_card(title: &'static str, detail: &'static str) -> impl IntoElement {
    div()
        .flex_1()
        .min_w_0()
        .px(px(10.0))
        .py(px(8.0))
        .rounded(px(2.0))
        .bg(c(BG_SURFACE))
        .border_1()
        .border_color(c(BORDER_SUBTLE))
        .flex()
        .flex_col()
        .gap(px(3.0))
        .child(
            div()
                .font_family(FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(ACCENT))
                .child(title),
        )
        .child(
            div()
                .text_size(px(11.0))
                .text_color(c(TEXT_SECONDARY))
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .child(detail),
        )
}

fn meta_row(label: &str, value: &str) -> impl IntoElement {
    div()
        .w_full()
        .flex()
        .items_center()
        .gap(px(10.0))
        .child(
            div()
                .w(px(86.0))
                .flex_shrink_0()
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .text_color(c(TEXT_MUTED))
                .child(label.to_string()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .text_color(c(TEXT_PRIMARY))
                .child(value.to_string()),
        )
}

fn checkbox_row(
    id: &'static str,
    checked: bool,
    label: &'static str,
    hint: &'static str,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .w_full()
        .h(px(31.0))
        .px(px(10.0))
        .rounded(px(2.0))
        .bg(c(BG_SURFACE))
        .border_1()
        .border_color(if checked {
            ca(ACCENT, 0x44)
        } else {
            c(BORDER_SUBTLE)
        })
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .cursor_pointer()
        .hover(|s| s.bg(c(BG_ELEVATED)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap(px(9.0))
                .child(
                    div()
                        .w(px(14.0))
                        .h(px(14.0))
                        .flex_shrink_0()
                        .rounded(px(2.0))
                        .bg(if checked { c(ACCENT_BG) } else { c(BG_INPUT) })
                        .border_1()
                        .border_color(if checked { c(ACCENT) } else { c(BORDER) })
                        .flex()
                        .items_center()
                        .justify_center()
                        .when(checked, |b| {
                            b.child(
                                div()
                                    .font_family(FONT_MONO)
                                    .text_size(px(9.5))
                                    .text_color(c(TEXT_PRIMARY))
                                    .child("✓"),
                            )
                        }),
                )
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_size(px(11.5))
                        .text_color(c(TEXT_PRIMARY))
                        .child(label),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .text_color(c(TEXT_MUTED))
                .whitespace_nowrap()
                .child(hint),
        )
}

fn secondary_btn(
    id: &'static str,
    label: &'static str,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> gpui::AnyElement {
    div()
        .id(id)
        .h(px(30.0))
        .px(px(14.0))
        .rounded(px(2.0))
        .bg(c(BG_ELEVATED))
        .border_1()
        .border_color(c(BORDER))
        .flex()
        .items_center()
        .text_size(px(11.5))
        .text_color(c(TEXT_PRIMARY))
        .cursor_pointer()
        .hover(|s| s.bg(c(BG_HOVER)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
        .into_any_element()
}

fn primary_btn(
    id: &'static str,
    label: &'static str,
    enabled: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> gpui::AnyElement {
    let mut el = div()
        .id(id)
        .h(px(30.0))
        .px(px(16.0))
        .rounded(px(2.0))
        .bg(if enabled { c(ACCENT_BG) } else { c(BG_SURFACE) })
        .border_1()
        .border_color(if enabled { c(ACCENT) } else { c(BORDER_SUBTLE) })
        .flex()
        .items_center()
        .text_size(px(11.5))
        .text_color(if enabled {
            c(TEXT_PRIMARY)
        } else {
            c(TEXT_MUTED)
        });
    if enabled {
        el = el
            .cursor_pointer()
            .hover(|s| s.bg(c(ACCENT_BG_HOVER)))
            .on_mouse_down(MouseButton::Left, on_click);
    }
    el.child(label).into_any_element()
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

        let (w, h) = cli.window_size.unwrap_or((740.0, 490.0));
        let bounds = Bounds::centered(None, size(px(w), px(h)), cx);
        let init_cli = cli.clone();

        if let Ok(handle) = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(700.0), px(470.0))),
                is_movable: true,
                is_resizable: false,
                is_minimizable: true,
                titlebar: Some(TitlebarOptions {
                    title: Some(format!("{APP_NAME} Setup v{APP_VERSION}").into()),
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
