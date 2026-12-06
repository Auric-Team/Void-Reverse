use std::sync::{Arc, OnceLock};

use gpui::{
    Context, Image, ImageFormat, InteractiveElement, IntoElement, MouseButton, ParentElement,
    PathBuilder, Styled, Window, WindowControlArea, canvas, div, img, point, prelude::*, px,
};

fn app_icon_image() -> Arc<Image> {
    static ICON: OnceLock<Arc<Image>> = OnceLock::new();
    ICON.get_or_init(|| {
        Arc::new(Image::from_bytes(
            ImageFormat::Png,
            include_bytes!("../../assets/app.png").to_vec(),
        ))
    })
    .clone()
}

use crate::ui::state::{ActiveMenu, ActiveModal, BottomTab, SearchMode, SidebarTab, ViewMode};
use crate::ui::theme::{self, ThemeId, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::updater::UpdateStatus;

pub const TITLEBAR_HEIGHT: f32 = 30.0;
const CONTROL_BTN_WIDTH: f32 = 44.0;
const CLOSE_HOVER_BG: u32 = 0xC42B1C;

/// Custom dark native-hit-tested Windows titlebar with integrated IDE menu bar.
///
/// IMPORTANT: Mounted as a sibling ABOVE `.track_focus(...)` so `WindowControlArea`
/// drag and caption buttons work natively with Windows 10/11 Snap Layouts.
pub fn render_titlebar(
    ws: &VoidWorkspace,
    window: &Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let is_maximized = window.is_maximized();
    let active_menu = ws.state.active_menu;

    let breadcrumb = if let Some(analysis) = &ws.state.analysis {
        let mut s = format!(
            "{}  [{} \u{00B7} {}]",
            analysis.image.file_name,
            analysis.image.format.display_name(),
            analysis.image.arch.display_name(),
        );
        if let Some(fva) = ws.state.selected_func_va
            && let Some(func) = analysis.function_at(fva)
        {
            let name = ws.state.display_func_name(func);
            s.push_str("  \u{2014}  ");
            s.push_str(name);
        }
        s
    } else {
        "Binary Analysis Workstation".to_string()
    };

    let update_pill: Option<(String, u32, u32)> = match &ws.state.update_status {
        UpdateStatus::Available(info) => {
            Some((format!("v{} available", info.version), t.accent, t.accent_dim))
        }
        UpdateStatus::Downloading { progress, .. } => Some((
            format!("Updating {:.0}%", progress.percent.clamp(0.0, 100.0)),
            t.accent,
            t.accent_dim,
        )),
        UpdateStatus::ReadyToApply { info, .. } => {
            if ws.state.update_apply_on_exit_armed {
                Some((
                    format!("v{} on exit", info.version),
                    t.status_ok,
                    t.bg_elevated,
                ))
            } else {
                Some((
                    "Restart to Update".to_string(),
                    t.status_ok,
                    t.bg_elevated,
                ))
            }
        }
        _ => None,
    };

    div()
        .id("void-titlebar")
        .h(px(TITLEBAR_HEIGHT))
        .w_full()
        .flex_shrink_0()
        .bg(c(t.bg_titlebar))
        .border_b_1()
        .border_color(c(t.border_subtle))
        .flex()
        .items_center()
        .justify_between()
        // Brand mark + Native Menu Bar (non-drag clickable controls)
        .child(
            div()
                .h_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .pl(px(10.0))
                .gap(px(2.0))
                .child(
                    div()
                        .mr(px(6.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            img(app_icon_image())
                                .w(px(16.0))
                                .h(px(16.0))
                                .flex_shrink_0(),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_primary))
                                .whitespace_nowrap()
                                .child("VOID"),
                        ),
                )
                .children(ActiveMenu::BAR.iter().enumerate().map(|(i, &menu)| {
                    let is_open = active_menu == menu;
                    div()
                        .id(("menu-bar-item", i))
                        .h(px(22.0))
                        .px(px(7.0))
                        .rounded(px(2.0))
                        .flex()
                        .items_center()
                        .text_size(px(11.5))
                        .bg(if is_open {
                            c(t.bg_elevated)
                        } else {
                            ca(t.bg_titlebar, 0)
                        })
                        .text_color(if is_open {
                            c(t.text_primary)
                        } else {
                            c(t.text_secondary)
                        })
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                this.state.active_menu = if this.state.active_menu == menu {
                                    ActiveMenu::None
                                } else {
                                    menu
                                };
                                cx.notify();
                            }),
                        )
                        .child(menu.label())
                })),
        )
        // Center draggable caption region showing active binary + function
        .child(
            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .flex_col()
                .when(!is_maximized, |d| d.child(div().h(px(3.0)).w_full()))
                .child(
                    div()
                        .id("void-titlebar-drag")
                        .window_control_area(WindowControlArea::Drag)
                        .flex_1()
                        .min_w_0()
                        .w_full()
                        .px(px(12.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .overflow_hidden()
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_muted))
                                .child(breadcrumb),
                        ),
                ),
        )
        // Subtle update status pill (only visible when an update is active)
        .children(update_pill.map(|(label, fg, bg_col)| {
            div()
                .id("tb-update-pill")
                .h(px(20.0))
                .px(px(7.0))
                .mr(px(6.0))
                .flex_shrink_0()
                .rounded(px(2.0))
                .bg(c(bg_col))
                .border_1()
                .border_color(c(fg))
                .flex()
                .items_center()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .text_color(c(fg))
                .whitespace_nowrap()
                .cursor_pointer()
                .hover(|s| s.bg(c(t.bg_hover)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _ev, window, cx| {
                        this.open_modal(ActiveModal::Update, window, cx);
                    }),
                )
                .child(label)
        }))
        // Right Windows native caption buttons
        .child(
            div()
                .h_full()
                .flex_shrink_0()
                .flex()
                .child(
                    div()
                        .id("win-ctrl-min")
                        .window_control_area(WindowControlArea::Min)
                        .w(px(CONTROL_BTN_WIDTH))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .child(div().w(px(10.0)).h(px(1.0)).bg(c(t.text_secondary))),
                )
                .child(
                    div()
                        .id("win-ctrl-max")
                        .window_control_area(WindowControlArea::Max)
                        .w(px(CONTROL_BTN_WIDTH))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .child(render_max_restore_glyph(is_maximized)),
                )
                .child(
                    div()
                        .id("win-ctrl-close")
                        .window_control_area(WindowControlArea::Close)
                        .w(px(CONTROL_BTN_WIDTH))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(c(CLOSE_HOVER_BG)))
                        .child(render_close_glyph()),
                ),
        )
}

/// Renders the active dropdown menu overlay anchored below the menu bar.
pub fn render_menu_dropdown_overlay(
    ws: &VoidWorkspace,
    cx: &mut Context<VoidWorkspace>,
) -> Option<gpui::AnyElement> {
    let menu = ws.state.active_menu;
    if matches!(menu, ActiveMenu::None) {
        return None;
    }
    let t = theme::p();

    let left_offset: f32 = match menu {
        ActiveMenu::File => 58.0,
        ActiveMenu::Edit => 94.0,
        ActiveMenu::Jump => 132.0,
        ActiveMenu::Search => 176.0,
        ActiveMenu::View => 228.0,
        ActiveMenu::Analysis => 272.0,
        ActiveMenu::Types => 334.0,
        ActiveMenu::Options => 382.0,
        ActiveMenu::None => 0.0,
    };

    enum MenuEntry {
        Sep,
        Action(
            String,
            &'static str,
            bool,
            Box<dyn Fn(&mut VoidWorkspace, &mut Window, &mut Context<VoidWorkspace>)>,
        ),
    }

    let items: Vec<MenuEntry> = match menu {
        ActiveMenu::File => vec![
            MenuEntry::Action(
                "Open Binary...".into(),
                "Ctrl+O",
                false,
                Box::new(|w, _win, cx| w.open_binary_dialog(cx)),
            ),
            MenuEntry::Action(
                "Load Project (.vrev / .voidproj)...".into(),
                "",
                false,
                Box::new(|w, _win, cx| w.load_project_dialog(cx)),
            ),
            MenuEntry::Action(
                "Save Project".into(),
                "Ctrl+S",
                false,
                Box::new(|w, _win, cx| w.save_project_dialog(cx)),
            ),
            MenuEntry::Sep,
            MenuEntry::Action(
                "Export Full Pseudo-C (.c)...".into(),
                "Ctrl+Shift+E",
                false,
                Box::new(|w, _win, cx| w.export_all_c(cx)),
            ),
            MenuEntry::Action(
                "Export Disassembly (.asm)...".into(),
                "",
                false,
                Box::new(|w, _win, cx| w.export_disasm_asm(cx)),
            ),
            MenuEntry::Action(
                "Export Symbols (.json)...".into(),
                "",
                false,
                Box::new(|w, _win, cx| w.export_symbols_json(cx)),
            ),
            MenuEntry::Action(
                "Export IDA Script (.idc)...".into(),
                "",
                false,
                Box::new(|w, _win, cx| w.export_ida_idc_dialog(cx)),
            ),
            MenuEntry::Action(
                "Export Ghidra Script (.py)...".into(),
                "",
                false,
                Box::new(|w, _win, cx| w.export_ghidra_py_dialog(cx)),
            ),
            MenuEntry::Action(
                "Export Patched Binary...".into(),
                "",
                false,
                Box::new(|w, _win, cx| w.export_patched_binary(cx)),
            ),
            MenuEntry::Sep,
            MenuEntry::Action(
                "Exit".into(),
                "Alt+F4",
                false,
                Box::new(|_w, _win, cx| cx.quit()),
            ),
        ],
        ActiveMenu::Edit => vec![
            MenuEntry::Action(
                "Rename Symbol / Function...".into(),
                "N",
                false,
                Box::new(|w, win, cx| {
                    let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                    if va != 0 {
                        w.open_modal(ActiveModal::Rename(va), win, cx);
                    }
                }),
            ),
            MenuEntry::Action(
                "Set Function Prototype / Type...".into(),
                "Y",
                false,
                Box::new(|w, win, cx| {
                    let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                    if va != 0 {
                        w.open_modal(ActiveModal::Retype(va), win, cx);
                    }
                }),
            ),
            MenuEntry::Action(
                "Inline Comment...".into(),
                ";",
                false,
                Box::new(|w, win, cx| {
                    if w.state.current_va != 0 {
                        w.open_modal(ActiveModal::Comment(w.state.current_va), win, cx);
                    }
                }),
            ),
            MenuEntry::Action(
                "Patch Bytes...".into(),
                "Ctrl+E",
                false,
                Box::new(|w, win, cx| {
                    if w.state.current_va != 0 {
                        w.open_modal(ActiveModal::PatchBytes(w.state.current_va), win, cx);
                    }
                }),
            ),
            MenuEntry::Sep,
            MenuEntry::Action(
                "Make Signature (SigMaker)".into(),
                "",
                false,
                Box::new(|w, win, cx| {
                    let va = w.state.current_va;
                    if va != 0 {
                        w.open_sigmaker(va, win, cx);
                    }
                }),
            ),
            MenuEntry::Action(
                "Toggle Bookmark".into(),
                "B",
                false,
                Box::new(|w, _win, cx| w.toggle_bookmark(w.state.current_va, cx)),
            ),
            MenuEntry::Sep,
            MenuEntry::Action(
                "Undo".into(),
                "Ctrl+Z",
                false,
                Box::new(|w, _win, cx| w.undo(cx)),
            ),
            MenuEntry::Action(
                "Redo".into(),
                "Ctrl+Y",
                false,
                Box::new(|w, _win, cx| w.redo(cx)),
            ),
        ],
        ActiveMenu::Jump => vec![
            MenuEntry::Action(
                "Jump to Address / Symbol...".into(),
                "G",
                false,
                Box::new(|w, win, cx| w.open_modal(ActiveModal::GoTo, win, cx)),
            ),
            MenuEntry::Action(
                "Jump to XREFs...".into(),
                "X",
                false,
                Box::new(|w, win, cx| {
                    let va = w.state.current_va;
                    if va != 0 {
                        w.open_modal(ActiveModal::Xrefs(va), win, cx);
                    }
                }),
            ),
            MenuEntry::Action(
                "Jump to Entry Point".into(),
                "",
                false,
                Box::new(|w, _win, cx| {
                    if let Some(ep) = w.state.analysis.as_ref().map(|a| a.image.entry_point) {
                        w.jump_to_va(ep, true, cx);
                    }
                }),
            ),
            MenuEntry::Sep,
            MenuEntry::Action(
                "Navigate Back".into(),
                "Esc / Alt+Left",
                false,
                Box::new(|w, _win, cx| w.nav_back(cx)),
            ),
            MenuEntry::Action(
                "Navigate Forward".into(),
                "Alt+Right",
                false,
                Box::new(|w, _win, cx| w.nav_forward(cx)),
            ),
        ],
        ActiveMenu::Search => vec![
            MenuEntry::Action(
                "AOB / Byte Sequence...".into(),
                "Alt+B",
                false,
                Box::new(|w, win, cx| w.open_modal(ActiveModal::AobScan, win, cx)),
            ),
            MenuEntry::Action(
                "Text / String Search...".into(),
                "Alt+T",
                false,
                Box::new(|w, win, cx| w.open_modal(ActiveModal::TextSearch, win, cx)),
            ),
            MenuEntry::Action(
                "Immediate Value Search".into(),
                "",
                false,
                Box::new(|w, win, cx| {
                    w.state.show_bottom = true;
                    w.state.bottom_tab = BottomTab::AobSearch;
                    w.state.search_mode = SearchMode::Immediate;
                    w.state.aob_input.focus.focus(win);
                    cx.notify();
                }),
            ),
            MenuEntry::Action(
                "Instruction Mnemonic Search".into(),
                "",
                false,
                Box::new(|w, win, cx| {
                    w.state.show_bottom = true;
                    w.state.bottom_tab = BottomTab::AobSearch;
                    w.state.search_mode = SearchMode::Instruction;
                    w.state.aob_input.focus.focus(win);
                    cx.notify();
                }),
            ),
            MenuEntry::Sep,
            MenuEntry::Action(
                "Filter Navigator Sidebar".into(),
                "Ctrl+F",
                false,
                Box::new(|w, win, cx| {
                    w.state.show_sidebar = true;
                    w.state.sidebar_filter.focus.focus(win);
                    cx.notify();
                }),
            ),
            MenuEntry::Action(
                "Command Palette...".into(),
                "Ctrl+P",
                false,
                Box::new(|w, win, cx| w.open_modal(ActiveModal::CommandPalette, win, cx)),
            ),
        ],
        ActiveMenu::View => {
            let mut v = vec![
                MenuEntry::Action(
                    "Overview".into(),
                    "",
                    ws.state.view_mode == ViewMode::Overview,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::Overview;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Split (Disasm + Decompile)".into(),
                    "",
                    ws.state.view_mode == ViewMode::Split,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::Split;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Disassembly".into(),
                    "Tab",
                    ws.state.view_mode == ViewMode::Disasm,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::Disasm;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Decompiler (Pseudo-C)".into(),
                    "Tab",
                    ws.state.view_mode == ViewMode::Decompile,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::Decompile;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Control Flow Graph".into(),
                    "Space",
                    ws.state.view_mode == ViewMode::Graph,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::Graph;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Call Graph".into(),
                    "",
                    ws.state.view_mode == ViewMode::CallGraph,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::CallGraph;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Hex Editor".into(),
                    "",
                    ws.state.view_mode == ViewMode::Hex,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::Hex;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Local Types / Structs".into(),
                    "",
                    ws.state.view_mode == ViewMode::Types,
                    Box::new(|w, _win, cx| {
                        w.state.view_mode = ViewMode::Types;
                        cx.notify();
                    }),
                ),
                MenuEntry::Sep,
                MenuEntry::Action(
                    "Navigator Sidebar".into(),
                    "",
                    ws.state.show_sidebar,
                    Box::new(|w, _win, cx| {
                        w.state.show_sidebar = !w.state.show_sidebar;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Inspector Dock".into(),
                    "",
                    ws.state.show_inspector,
                    Box::new(|w, _win, cx| {
                        w.state.show_inspector = !w.state.show_inspector;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Utility Drawer".into(),
                    "",
                    ws.state.show_bottom,
                    Box::new(|w, _win, cx| {
                        w.state.show_bottom = !w.state.show_bottom;
                        cx.notify();
                    }),
                ),
                MenuEntry::Action(
                    "Binary Navigation Band".into(),
                    "",
                    ws.state.show_nav_band,
                    Box::new(|w, _win, cx| {
                        w.state.show_nav_band = !w.state.show_nav_band;
                        cx.notify();
                    }),
                ),
            ];
            v.push(MenuEntry::Sep);
            v.push(MenuEntry::Action(
                "Reset Pane Layout".into(),
                "",
                false,
                Box::new(|w, _win, cx| {
                    w.state.sidebar_width = 272.0;
                    w.state.inspector_width = 280.0;
                    w.state.drawer_height = 200.0;
                    w.state.split_ratio = 0.5;
                    cx.notify();
                }),
            ));
            v
        }
        ActiveMenu::Analysis => vec![
            MenuEntry::Action(
                "Re-analyze Binary".into(),
                "",
                false,
                Box::new(|w, _win, cx| {
                    if let Some(path) = w.state.analysis.as_ref().map(|a| a.image.path.clone()) {
                        w.start_loading_binary(path, cx);
                    }
                }),
            ),
            MenuEntry::Action(
                "Demangle C++ / Rust / MSVC Names".into(),
                "",
                ws.state.demangle_names,
                Box::new(|w, _win, cx| {
                    w.state.demangle_names = !w.state.demangle_names;
                    w.state.recompute_sidebar_filter();
                    w.state.decompile_cache.clear();
                    if let Some(fva) = w.state.selected_func_va {
                        w.state.build_disasm_rows_for_func(fva);
                        w.refresh_active_decompile(fva);
                    }
                    cx.notify();
                }),
            ),
            MenuEntry::Action(
                "Synchronize Disasm & Decompile".into(),
                "",
                ws.state.sync_views,
                Box::new(|w, _win, cx| {
                    w.state.sync_views = !w.state.sync_views;
                    cx.notify();
                }),
            ),
            MenuEntry::Sep,
            MenuEntry::Action(
                "Open Names Table".into(),
                "",
                false,
                Box::new(|w, _win, cx| {
                    w.state.show_sidebar = true;
                    w.state.sidebar_tab = SidebarTab::Names;
                    cx.notify();
                }),
            ),
        ],
        ActiveMenu::Types => vec![
            MenuEntry::Action(
                "Open Local Types Manager".into(),
                "",
                ws.state.view_mode == ViewMode::Types,
                Box::new(|w, _win, cx| {
                    w.state.view_mode = ViewMode::Types;
                    cx.notify();
                }),
            ),
            MenuEntry::Action(
                "Add C Struct / Enum...".into(),
                "",
                false,
                Box::new(|w, win, cx| w.open_modal(ActiveModal::AddStruct, win, cx)),
            ),
            MenuEntry::Action(
                "Edit Active Function Prototype...".into(),
                "Y",
                false,
                Box::new(|w, win, cx| {
                    let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                    if va != 0 {
                        w.open_modal(ActiveModal::Retype(va), win, cx);
                    }
                }),
            ),
        ],
        ActiveMenu::Options => {
            let mut v = Vec::new();
            for tid in ThemeId::ALL {
                v.push(MenuEntry::Action(
                    format!("Theme: {}", tid.label()),
                    "",
                    ws.state.theme == tid,
                    Box::new(move |w, _win, cx| {
                        w.set_theme(tid, cx);
                    }),
                ));
            }
            v.push(MenuEntry::Sep);
            v.push(MenuEntry::Action(
                "Show Raw Instruction Bytes".into(),
                "",
                ws.state.show_bytes_in_disasm,
                Box::new(|w, _win, cx| {
                    w.state.show_bytes_in_disasm = !w.state.show_bytes_in_disasm;
                    cx.notify();
                }),
            ));
            v.push(MenuEntry::Action(
                "Show Stack Pointer Delta".into(),
                "",
                ws.state.show_stack_delta,
                Box::new(|w, _win, cx| {
                    w.state.show_stack_delta = !w.state.show_stack_delta;
                    cx.notify();
                }),
            ));
            v.push(MenuEntry::Sep);
            v.push(MenuEntry::Action(
                "Check for Updates...".into(),
                "",
                false,
                Box::new(|w, win, cx| {
                    w.open_update_modal_and_check(win, cx);
                }),
            ));
            v.push(MenuEntry::Action(
                "Auto-Check for Updates".into(),
                "",
                ws.state.updater_config.auto_check_on_startup,
                Box::new(|w, _win, cx| {
                    w.toggle_auto_check_updates(cx);
                }),
            ));
            v.push(MenuEntry::Action(
                "Include Pre-Releases".into(),
                "",
                ws.state.updater_config.allow_prereleases,
                Box::new(|w, _win, cx| {
                    w.toggle_update_prereleases(cx);
                }),
            ));
            v
        }
        ActiveMenu::None => Vec::new(),
    };

    Some(
        div()
            .id("menu-dropdown-backdrop")
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, _w, cx| {
                    this.state.active_menu = ActiveMenu::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("menu-dropdown-panel")
                    .absolute()
                    .top(px(0.0))
                    .left(px(left_offset))
                    .w(px(252.0))
                    .py(px(4.0))
                    .bg(c(t.bg_panel))
                    .border_1()
                    .border_color(c(t.border))
                    .rounded(px(2.0))
                    .flex()
                    .flex_col()
                    .on_mouse_down(MouseButton::Left, |_ev, _w, cx| {
                        cx.stop_propagation();
                    })
                    .children(items.into_iter().enumerate().map(|(i, item)| match item {
                        MenuEntry::Sep => div()
                            .h(px(1.0))
                            .my(px(4.0))
                            .mx(px(8.0))
                            .bg(c(t.border_subtle))
                            .into_any_element(),
                        MenuEntry::Action(label, shortcut, checked, act) => div()
                            .id(("menu-act", i))
                            .h(px(24.0))
                            .px(px(10.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(t.bg_hover)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev, window, cx| {
                                    this.state.active_menu = ActiveMenu::None;
                                    act(this, window, cx);
                                }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .min_w_0()
                                    .child(
                                        div()
                                            .w(px(10.0))
                                            .font_family(theme::FONT_MONO)
                                            .text_size(px(10.0))
                                            .text_color(c(t.accent))
                                            .child(if checked { "\u{2713}" } else { "" }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(c(t.text_primary))
                                            .whitespace_nowrap()
                                            .child(label),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(10.0))
                                    .text_color(c(t.text_muted))
                                    .child(shortcut),
                            )
                            .into_any_element(),
                    })),
            )
            .into_any_element(),
    )
}

fn render_max_restore_glyph(is_maximized: bool) -> gpui::AnyElement {
    let t = theme::p();
    if is_maximized {
        div()
            .relative()
            .w(px(10.0))
            .h(px(10.0))
            .child(
                div()
                    .absolute()
                    .top(px(0.0))
                    .right(px(0.0))
                    .w(px(8.0))
                    .h(px(8.0))
                    .border_1()
                    .border_color(c(t.text_secondary)),
            )
            .child(
                div()
                    .absolute()
                    .bottom(px(0.0))
                    .left(px(0.0))
                    .w(px(8.0))
                    .h(px(8.0))
                    .bg(c(t.bg_titlebar))
                    .border_1()
                    .border_color(c(t.text_secondary)),
            )
            .into_any_element()
    } else {
        div()
            .w(px(9.0))
            .h(px(9.0))
            .border_1()
            .border_color(c(t.text_secondary))
            .into_any_element()
    }
}

fn render_close_glyph() -> impl IntoElement {
    let col = c(theme::p().text_primary);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut p1 = PathBuilder::stroke(px(1.2));
            p1.move_to(point(px(x0 + 0.5), px(y0 + 0.5)));
            p1.line_to(point(px(x0 + w - 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p1.build() {
                window.paint_path(path, col);
            }

            let mut p2 = PathBuilder::stroke(px(1.2));
            p2.move_to(point(px(x0 + w - 0.5), px(y0 + 0.5)));
            p2.line_to(point(px(x0 + 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p2.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(10.0))
    .h(px(10.0))
}
