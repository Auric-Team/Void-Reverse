use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use gpui::{
    Context, FontWeight, Image, ImageFormat, InteractiveElement, IntoElement, MouseButton,
    ParentElement, PathBuilder, StatefulInteractiveElement, Styled, Window, WindowControlArea,
    canvas, div, img, point, prelude::*, px,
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
use void_reverse::updater::{UpdateStage, UpdateStatus};

pub const TITLEBAR_HEIGHT: f32 = 30.0;
const CONTROL_BTN_WIDTH: f32 = 44.0;
const CLOSE_HOVER_BG: u32 = 0xC42B1C;
// Vibrant primary blue intentionally preserved across all themes for update availability pills.
const UPDATE_BLUE_BG: u32 = 0x3A76F0;
const UPDATE_BLUE_HOVER: u32 = 0x4C86F7;
const UPDATE_BLUE_BORDER: u32 = 0x76A7FF;
const UPDATE_ARMED_BG: u32 = 0x1D396B;
const UPDATE_ARMED_HOVER: u32 = 0x254885;

// Measured X anchor per top-level menu bar button (indexed matching `ActiveMenu::BAR`).
static MENU_LEFT_BITS: [AtomicU32; 8] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];

fn menu_bar_index(menu: ActiveMenu) -> Option<usize> {
    ActiveMenu::BAR.iter().position(|&m| m == menu)
}

fn fallback_menu_left(menu: ActiveMenu) -> f32 {
    match menu {
        ActiveMenu::File => 68.0,
        ActiveMenu::Edit => 104.0,
        ActiveMenu::Jump => 142.0,
        ActiveMenu::Search => 186.0,
        ActiveMenu::View => 238.0,
        ActiveMenu::Analysis => 282.0,
        ActiveMenu::Types => 344.0,
        ActiveMenu::Options => 392.0,
        ActiveMenu::None => 0.0,
    }
}

fn store_menu_left(idx: usize, x: f32) {
    if let Some(slot) = MENU_LEFT_BITS.get(idx)
        && x.is_finite()
        && x > 0.0
    {
        slot.store(x.to_bits(), Ordering::Relaxed);
    }
}

fn measured_menu_left(menu: ActiveMenu) -> f32 {
    if let Some(idx) = menu_bar_index(menu) {
        let bits = MENU_LEFT_BITS[idx].load(Ordering::Relaxed);
        if bits != 0 {
            let x = f32::from_bits(bits);
            if x.is_finite() && x > 0.0 {
                return x;
            }
        }
    }
    fallback_menu_left(menu)
}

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
    let vw: f32 = window.viewport_size().width.into();

    // Estimate safe center drag breadcrumb char budget so GPUI never slices glyphs mid-stroke.
    let approx_center_px = (vw - 445.0 - 290.0).max(0.0);
    let max_bc_chars = ((approx_center_px / 6.3).floor() as usize).min(96);

    let breadcrumb = if max_bc_chars < 10 {
        String::new()
    } else if let Some(analysis) = &ws.state.analysis {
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
        theme::truncate_ellipsis(&s, max_bc_chars)
    } else {
        theme::truncate_ellipsis("Binary Analysis Workstation", max_bc_chars)
    };

    let update_pill = render_titlebar_update_control(ws, cx);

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
                        .mr(px(8.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            img(app_icon_image())
                                .w(px(16.0))
                                .h(px(16.0))
                                .rounded(px(3.0))
                                .flex_shrink_0(),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(11.0))
                                .text_color(c(t.text_primary))
                                .whitespace_nowrap()
                                .child("VOID"),
                        ),
                )
                .children(ActiveMenu::BAR.iter().enumerate().map(|(i, &menu)| {
                    let is_open = active_menu == menu;
                    div()
                        .id(("menu-bar-item", i))
                        .relative()
                        .h(px(22.0))
                        .px(px(7.0))
                        .rounded(px(theme::RADIUS_CONTROL))
                        .flex()
                        .items_center()
                        .font_family(theme::FONT_UI)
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
                        .on_hover(cx.listener(move |this, hovered: &bool, _w, cx| {
                            if *hovered
                                && this.state.active_menu != ActiveMenu::None
                                && this.state.active_menu != menu
                            {
                                this.state.active_menu = menu;
                                cx.notify();
                            }
                        }))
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
                        // Record exact anchor X for dropdown alignment across DPI scales
                        .child(
                            div()
                                .absolute()
                                .inset_0()
                                .child(
                                    canvas(
                                        |_bounds, _window, _cx| (),
                                        move |bounds, _state, _window, _cx| {
                                            let ox: f32 = bounds.origin.x.into();
                                            store_menu_left(i, ox);
                                        },
                                    )
                                    .size_full(),
                                ),
                        )
                        .child(div().relative().child(menu.label()))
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
                        .when(!breadcrumb.is_empty(), |d| {
                            d.child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .font_family(if ws.state.analysis.is_some() {
                                        theme::FONT_MONO
                                    } else {
                                        theme::FONT_UI
                                    })
                                    .text_size(px(10.5))
                                    .text_color(c(t.text_muted))
                                    .child(breadcrumb),
                            )
                        }),
                ),
        )
        // Top-right update capsule (Check Updates / Downloading spinner / solid blue UPDATE ->)
        .child(
            div()
                .h_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(8.0))
                .pr(px(6.0))
                .child(update_pill)
                .child(div().w(px(1.0)).h(px(14.0)).bg(ca(t.border, 0x80))),
        )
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
                        .child(theme::render_close_x_glyph(10.0, t.text_primary)),
                ),
        )
}

/// Renders the active dropdown menu overlay anchored below the measured menu bar button.
pub fn render_menu_dropdown_overlay(
    ws: &VoidWorkspace,
    cx: &mut Context<VoidWorkspace>,
) -> Option<gpui::AnyElement> {
    let menu = ws.state.active_menu;
    if matches!(menu, ActiveMenu::None) {
        return None;
    }
    let t = theme::p();
    let has_bin = ws.state.analysis.is_some();
    let has_patches = !ws.state.annotations.patches.is_empty();
    let can_undo = !ws.state.undo_stack.is_empty();
    let can_redo = !ws.state.redo_stack.is_empty();
    let can_back = !ws.state.nav_back.is_empty();
    let can_fwd = !ws.state.nav_forward.is_empty();

    let left_offset = measured_menu_left(menu);

    type MenuCallback = Box<dyn Fn(&mut VoidWorkspace, &mut Window, &mut Context<VoidWorkspace>)>;
    enum MenuEntry {
        Sep,
        Action {
            label: String,
            shortcut: &'static str,
            checked: bool,
            enabled: bool,
            act: MenuCallback,
        },
    }

    fn item(
        label: impl Into<String>,
        shortcut: &'static str,
        checked: bool,
        enabled: bool,
        act: impl Fn(&mut VoidWorkspace, &mut Window, &mut Context<VoidWorkspace>) + 'static,
    ) -> MenuEntry {
        MenuEntry::Action {
            label: label.into(),
            shortcut,
            checked,
            enabled,
            act: Box::new(act),
        }
    }

    let items: Vec<MenuEntry> = match menu {
        ActiveMenu::File => vec![
            item("Open Binary...", "Ctrl+O", false, true, |w, _win, cx| {
                w.open_binary_dialog(cx);
            }),
            item(
                "Load Project (.vrev / .voidproj)...",
                "",
                false,
                true,
                |w, _win, cx| {
                    w.load_project_dialog(cx);
                },
            ),
            item("Save Project", "Ctrl+S", false, has_bin, |w, _win, cx| {
                w.save_project_dialog(cx);
            }),
            item(
                "Save Project As...",
                "Ctrl+Shift+S",
                false,
                has_bin,
                |w, _win, cx| {
                    w.save_project_as_dialog(cx);
                },
            ),
            MenuEntry::Sep,
            item(
                "Export Full Pseudo-C (.c)...",
                "Ctrl+Shift+E",
                false,
                has_bin,
                |w, _win, cx| w.export_all_c(cx),
            ),
            item(
                "Export C Header (.h)...",
                "",
                false,
                has_bin,
                |w, _win, cx| w.export_header_h_dialog(cx),
            ),
            item(
                "Export Disassembly (.asm)...",
                "",
                false,
                has_bin,
                |w, _win, cx| w.export_disasm_asm(cx),
            ),
            item(
                "Export Symbols (.json)...",
                "",
                false,
                has_bin,
                |w, _win, cx| w.export_symbols_json(cx),
            ),
            item(
                "Export IDA Script (.idc)...",
                "",
                false,
                has_bin,
                |w, _win, cx| w.export_ida_idc_dialog(cx),
            ),
            item(
                "Export Ghidra Script (.py)...",
                "",
                false,
                has_bin,
                |w, _win, cx| w.export_ghidra_py_dialog(cx),
            ),
            item(
                "Export Patched Binary...",
                "",
                false,
                has_bin && has_patches,
                |w, _win, cx| w.export_patched_binary(cx),
            ),
            MenuEntry::Sep,
            item("Exit", "Alt+F4", false, true, |_w, _win, cx| cx.quit()),
        ],
        ActiveMenu::Edit => vec![
            item(
                "Rename Symbol / Function...",
                "N",
                false,
                has_bin,
                |w, win, cx| {
                    if w.state.analysis.is_some() {
                        let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                        w.open_modal(ActiveModal::Rename(va), win, cx);
                    }
                },
            ),
            item(
                "Set Function Prototype / Type...",
                "Y",
                false,
                has_bin,
                |w, win, cx| {
                    if w.state.analysis.is_some() {
                        let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                        w.open_modal(ActiveModal::Retype(va), win, cx);
                    }
                },
            ),
            item("Inline Comment...", ";", false, has_bin, |w, win, cx| {
                if w.state.analysis.is_some() {
                    w.open_modal(ActiveModal::Comment(w.state.current_va), win, cx);
                }
            }),
            item("Patch Bytes...", "Ctrl+E", false, has_bin, |w, win, cx| {
                if w.state.analysis.is_some() {
                    w.open_modal(ActiveModal::PatchBytes(w.state.current_va), win, cx);
                }
            }),
            MenuEntry::Sep,
            item(
                "Make Signature (SigMaker)",
                "",
                false,
                has_bin,
                |w, win, cx| {
                    if w.state.analysis.is_some() {
                        let va = w.state.current_va;
                        w.open_sigmaker(va, win, cx);
                    }
                },
            ),
            item("Toggle Bookmark", "B", false, has_bin, |w, _win, cx| {
                if w.state.analysis.is_some() {
                    w.toggle_bookmark(w.state.current_va, cx);
                }
            }),
            MenuEntry::Sep,
            item("Undo", "Ctrl+Z", false, can_undo, |w, _win, cx| {
                w.undo(cx);
            }),
            item("Redo", "Ctrl+Y", false, can_redo, |w, _win, cx| {
                w.redo(cx);
            }),
        ],
        ActiveMenu::Jump => vec![
            item(
                "Jump to Address / Symbol...",
                "G",
                false,
                has_bin,
                |w, win, cx| w.open_modal(ActiveModal::GoTo, win, cx),
            ),
            item("Jump to XREFs...", "X", false, has_bin, |w, win, cx| {
                if w.state.analysis.is_some() {
                    let va = w.state.current_va;
                    w.open_modal(ActiveModal::Xrefs(va), win, cx);
                }
            }),
            item("Jump to Entry Point", "", false, has_bin, |w, _win, cx| {
                if let Some(ep) = w.state.analysis.as_ref().map(|a| a.image.entry_point) {
                    w.jump_to_va(ep, true, cx);
                }
            }),
            MenuEntry::Sep,
            item(
                "Navigate Back",
                "Esc / Alt+Left",
                false,
                can_back,
                |w, _win, cx| w.nav_back(cx),
            ),
            item(
                "Navigate Forward",
                "Alt+Right",
                false,
                can_fwd,
                |w, _win, cx| w.nav_forward(cx),
            ),
        ],
        ActiveMenu::Search => vec![
            item(
                "AOB / Byte Sequence...",
                "Alt+B",
                false,
                has_bin,
                |w, win, cx| w.open_modal(ActiveModal::AobScan, win, cx),
            ),
            item(
                "Text / String Search...",
                "Alt+T",
                false,
                has_bin,
                |w, win, cx| w.open_modal(ActiveModal::TextSearch, win, cx),
            ),
            item(
                "Immediate Value Search",
                "",
                false,
                has_bin,
                |w, win, cx| {
                    w.state.show_bottom = true;
                    w.state.bottom_tab = BottomTab::AobSearch;
                    w.state.search_mode = SearchMode::Immediate;
                    w.state.aob_input.focus.focus(win);
                    cx.notify();
                },
            ),
            item(
                "Instruction Mnemonic Search",
                "",
                false,
                has_bin,
                |w, win, cx| {
                    w.state.show_bottom = true;
                    w.state.bottom_tab = BottomTab::AobSearch;
                    w.state.search_mode = SearchMode::Instruction;
                    w.state.aob_input.focus.focus(win);
                    cx.notify();
                },
            ),
            MenuEntry::Sep,
            item(
                "Filter Navigator Sidebar",
                "Ctrl+F",
                false,
                true,
                |w, win, cx| {
                    w.state.show_sidebar = true;
                    w.state.sidebar_filter.focus.focus(win);
                    cx.notify();
                },
            ),
            item("Command Palette...", "Ctrl+P", false, true, |w, win, cx| {
                w.open_modal(ActiveModal::CommandPalette, win, cx);
            }),
        ],
        ActiveMenu::View => vec![
            item(
                "Overview",
                "",
                ws.state.view_mode == ViewMode::Overview,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Overview;
                    cx.notify();
                },
            ),
            item(
                "Split (Disasm + Decompile)",
                "",
                ws.state.view_mode == ViewMode::Split,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Split;
                    cx.notify();
                },
            ),
            item(
                "Disassembly",
                "Tab",
                ws.state.view_mode == ViewMode::Disasm,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Disasm;
                    cx.notify();
                },
            ),
            item(
                "Decompiler (Pseudo-C)",
                "Tab",
                ws.state.view_mode == ViewMode::Decompile,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Decompile;
                    cx.notify();
                },
            ),
            item(
                "Control Flow Graph",
                "Space",
                ws.state.view_mode == ViewMode::Graph,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Graph;
                    cx.notify();
                },
            ),
            item(
                "Call Graph",
                "",
                ws.state.view_mode == ViewMode::CallGraph,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::CallGraph;
                    cx.notify();
                },
            ),
            item(
                "Hex Editor",
                "",
                ws.state.view_mode == ViewMode::Hex,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Hex;
                    cx.notify();
                },
            ),
            item(
                "Local Types / Structs",
                "",
                ws.state.view_mode == ViewMode::Types,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Types;
                    cx.notify();
                },
            ),
            MenuEntry::Sep,
            item(
                "Navigator Sidebar",
                "",
                ws.state.show_sidebar,
                true,
                |w, _win, cx| {
                    w.state.show_sidebar = !w.state.show_sidebar;
                    cx.notify();
                },
            ),
            item(
                "Inspector Dock",
                "",
                ws.state.show_inspector,
                true,
                |w, _win, cx| {
                    w.state.show_inspector = !w.state.show_inspector;
                    cx.notify();
                },
            ),
            item(
                "Utility Drawer",
                "",
                ws.state.show_bottom,
                true,
                |w, _win, cx| {
                    w.state.show_bottom = !w.state.show_bottom;
                    cx.notify();
                },
            ),
            item(
                "Binary Navigation Band",
                "",
                ws.state.show_nav_band,
                true,
                |w, _win, cx| {
                    w.state.show_nav_band = !w.state.show_nav_band;
                    cx.notify();
                },
            ),
            MenuEntry::Sep,
            item("Reset Pane Layout", "", false, true, |w, _win, cx| {
                w.state.sidebar_width = 272.0;
                w.state.inspector_width = 280.0;
                w.state.drawer_height = 200.0;
                w.state.split_ratio = 0.5;
                cx.notify();
            }),
        ],
        ActiveMenu::Analysis => vec![
            item("Re-analyze Binary", "", false, has_bin, |w, _win, cx| {
                if let Some(path) = w.state.analysis.as_ref().map(|a| a.image.path.clone()) {
                    w.start_loading_binary(path, cx);
                }
            }),
            item(
                "Demangle C++ / Rust / MSVC Names",
                "",
                ws.state.demangle_names,
                true,
                |w, _win, cx| {
                    w.state.demangle_names = !w.state.demangle_names;
                    w.state.recompute_sidebar_filter();
                    w.state.decompile_cache.clear();
                    if let Some(fva) = w.state.selected_func_va {
                        w.state.build_disasm_rows_for_func(fva);
                        w.refresh_active_decompile(fva);
                    }
                    cx.notify();
                },
            ),
            item(
                "Synchronize Disasm & Decompile",
                "",
                ws.state.sync_views,
                true,
                |w, _win, cx| {
                    w.state.sync_views = !w.state.sync_views;
                    cx.notify();
                },
            ),
            MenuEntry::Sep,
            item("Open Names Table", "", false, has_bin, |w, _win, cx| {
                w.state.show_sidebar = true;
                w.state.sidebar_tab = SidebarTab::Names;
                cx.notify();
            }),
        ],
        ActiveMenu::Types => vec![
            item(
                "Open Local Types Manager",
                "",
                ws.state.view_mode == ViewMode::Types,
                true,
                |w, _win, cx| {
                    w.state.view_mode = ViewMode::Types;
                    cx.notify();
                },
            ),
            item("Add C Struct / Enum...", "", false, true, |w, win, cx| {
                w.open_modal(ActiveModal::AddStruct, win, cx);
            }),
            item(
                "Edit Active Function Prototype...",
                "Y",
                false,
                has_bin,
                |w, win, cx| {
                    if w.state.analysis.is_some() {
                        let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                        w.open_modal(ActiveModal::Retype(va), win, cx);
                    }
                },
            ),
        ],
        ActiveMenu::Options => {
            let mut v = Vec::new();
            for tid in ThemeId::ALL {
                v.push(item(
                    format!("Theme: {}", tid.label()),
                    "",
                    ws.state.theme == tid,
                    true,
                    move |w, _win, cx| {
                        w.set_theme(tid, cx);
                    },
                ));
            }
            v.push(MenuEntry::Sep);
            v.push(item(
                "Show Raw Instruction Bytes",
                "",
                ws.state.show_bytes_in_disasm,
                true,
                |w, _win, cx| {
                    w.state.show_bytes_in_disasm = !w.state.show_bytes_in_disasm;
                    cx.notify();
                },
            ));
            v.push(item(
                "Show Stack Pointer Delta",
                "",
                ws.state.show_stack_delta,
                true,
                |w, _win, cx| {
                    w.state.show_stack_delta = !w.state.show_stack_delta;
                    cx.notify();
                },
            ));
            v.push(MenuEntry::Sep);
            v.push(item(
                "Check for Updates...",
                "",
                false,
                true,
                |w, win, cx| {
                    w.open_update_modal_and_check(win, cx);
                },
            ));
            v.push(item(
                "Auto-Check for Updates",
                "",
                ws.state.updater_config.auto_check_on_startup,
                true,
                |w, _win, cx| {
                    w.toggle_auto_check_updates(cx);
                },
            ));
            v.push(item(
                "Include Pre-Releases",
                "",
                ws.state.updater_config.allow_prereleases,
                true,
                |w, _win, cx| {
                    w.toggle_update_prereleases(cx);
                },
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
                    .top(px(2.0))
                    .left(px(left_offset))
                    .min_w(px(258.0))
                    .p(px(4.0))
                    .bg(c(t.bg_panel))
                    .border_1()
                    .border_color(c(t.border))
                    .rounded(px(theme::RADIUS_MODAL))
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .on_mouse_down(MouseButton::Left, |_ev, _w, cx| {
                        cx.stop_propagation();
                    })
                    .children(items.into_iter().enumerate().map(|(i, entry)| match entry {
                        MenuEntry::Sep => div()
                            .h(px(1.0))
                            .my(px(4.0))
                            .mx(px(6.0))
                            .bg(c(t.border_subtle))
                            .into_any_element(),
                        MenuEntry::Action {
                            label,
                            shortcut,
                            checked,
                            enabled,
                            act,
                        } => {
                            let row = div()
                                .id(("menu-act", i))
                                .h(px(25.0))
                                .px(px(8.0))
                                .rounded(px(theme::RADIUS_CONTROL))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(16.0))
                                .font_family(theme::FONT_UI)
                                .when(enabled, |d| {
                                    d.cursor_pointer()
                                        .hover(|s| s.bg(c(t.bg_hover)))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _ev, window, cx| {
                                                this.state.active_menu = ActiveMenu::None;
                                                act(this, window, cx);
                                            }),
                                        )
                                })
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(7.0))
                                        .min_w_0()
                                        .child(
                                            div()
                                                .w(px(12.0))
                                                .h(px(12.0))
                                                .flex_shrink_0()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .when(checked, |d| {
                                                    d.child(theme::render_check_glyph(
                                                        10.0,
                                                        if enabled {
                                                            t.accent
                                                        } else {
                                                            t.text_muted
                                                        },
                                                    ))
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(if enabled {
                                                    c(t.text_primary)
                                                } else {
                                                    ca(t.text_muted, 0x99)
                                                })
                                                .whitespace_nowrap()
                                                .child(label),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(9.5))
                                        .text_color(if enabled {
                                            c(t.text_muted)
                                        } else {
                                            ca(t.text_muted, 0x70)
                                        })
                                        .child(shortcut),
                                );
                            row.into_any_element()
                        }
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

fn render_titlebar_update_control(
    ws: &VoidWorkspace,
    cx: &mut Context<VoidWorkspace>,
) -> gpui::AnyElement {
    let t = theme::p();
    match &ws.state.update_status {
        UpdateStatus::Available(_) => div()
            .id("tb-update-pill")
            .h(px(21.0))
            .px(px(11.0))
            .flex_shrink_0()
            .rounded(px(theme::RADIUS_PILL))
            .bg(c(UPDATE_BLUE_BG))
            .border_1()
            .border_color(ca(UPDATE_BLUE_BORDER, 0x66))
            .flex()
            .items_center()
            .gap(px(5.0))
            .font_family(theme::FONT_UI)
            .font_weight(FontWeight::SEMIBOLD)
            .text_size(px(10.5))
            .text_color(c(0xFFFFFF))
            .whitespace_nowrap()
            .cursor_pointer()
            .hover(|s| s.bg(c(UPDATE_BLUE_HOVER)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.open_modal(ActiveModal::Update, window, cx);
                }),
            )
            .child("Update Available")
            .child(render_arrow_right_glyph(0xFFFFFF))
            .into_any_element(),

        UpdateStatus::ReadyToApply { .. } if !ws.state.update_apply_on_exit_armed => div()
            .id("tb-update-pill")
            .h(px(21.0))
            .px(px(11.0))
            .flex_shrink_0()
            .rounded(px(theme::RADIUS_PILL))
            .bg(c(UPDATE_BLUE_BG))
            .border_1()
            .border_color(ca(UPDATE_BLUE_BORDER, 0x66))
            .flex()
            .items_center()
            .gap(px(5.0))
            .font_family(theme::FONT_UI)
            .font_weight(FontWeight::SEMIBOLD)
            .text_size(px(10.5))
            .text_color(c(0xFFFFFF))
            .whitespace_nowrap()
            .cursor_pointer()
            .hover(|s| s.bg(c(UPDATE_BLUE_HOVER)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.open_modal(ActiveModal::Update, window, cx);
                }),
            )
            .child("Restart to Update")
            .child(render_arrow_right_glyph(0xFFFFFF))
            .into_any_element(),

        UpdateStatus::ReadyToApply { .. } => div()
            .id("tb-update-pill")
            .h(px(21.0))
            .px(px(10.0))
            .flex_shrink_0()
            .rounded(px(theme::RADIUS_PILL))
            .bg(c(UPDATE_ARMED_BG))
            .border_1()
            .border_color(ca(UPDATE_BLUE_BG, 0xCC))
            .flex()
            .items_center()
            .gap(px(5.0))
            .font_family(theme::FONT_UI)
            .font_weight(FontWeight::MEDIUM)
            .text_size(px(10.5))
            .text_color(c(0xDCEBFF))
            .whitespace_nowrap()
            .cursor_pointer()
            .hover(|s| s.bg(c(UPDATE_ARMED_HOVER)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.open_modal(ActiveModal::Update, window, cx);
                }),
            )
            .child("Update on Exit")
            .into_any_element(),

        UpdateStatus::Downloading { progress, .. } => {
            let pct = progress.percent.clamp(0.0, 100.0);
            let label = match progress.stage {
                UpdateStage::Checking => "Checking Updates".to_string(),
                UpdateStage::Downloading if pct >= 1.0 && pct < 99.5 => {
                    format!("Downloading Update {pct:.0}%")
                }
                UpdateStage::Downloading => "Downloading Update".to_string(),
                UpdateStage::Verifying => "Verifying Update".to_string(),
                UpdateStage::Extracting => "Extracting Update".to_string(),
                UpdateStage::ReadyToRestart => "Finalizing Update".to_string(),
            };
            div()
                .id("tb-update-pill")
                .h(px(21.0))
                .px(px(10.0))
                .flex_shrink_0()
                .rounded(px(theme::RADIUS_PILL))
                .bg(c(t.bg_elevated))
                .border_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(10.5))
                .text_color(c(t.text_primary))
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
                .child(render_spinner_glyph(t.text_secondary))
                .into_any_element()
        }

        UpdateStatus::Checking => div()
            .id("tb-update-pill")
            .h(px(21.0))
            .px(px(10.0))
            .flex_shrink_0()
            .rounded(px(theme::RADIUS_PILL))
            .bg(c(t.bg_elevated))
            .border_1()
            .border_color(c(t.border))
            .flex()
            .items_center()
            .gap(px(6.0))
            .font_family(theme::FONT_UI)
            .font_weight(FontWeight::MEDIUM)
            .text_size(px(10.5))
            .text_color(c(t.text_primary))
            .whitespace_nowrap()
            .cursor_pointer()
            .hover(|s| s.bg(c(t.bg_hover)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.open_modal(ActiveModal::Update, window, cx);
                }),
            )
            .child("Checking Updates")
            .child(render_spinner_glyph(t.text_secondary))
            .into_any_element(),

        UpdateStatus::Error { .. } => div()
            .id("tb-update-pill")
            .h(px(21.0))
            .px(px(10.0))
            .flex_shrink_0()
            .rounded(px(theme::RADIUS_PILL))
            .bg(ca(t.status_err, 0x1E))
            .border_1()
            .border_color(ca(t.status_err, 0x80))
            .flex()
            .items_center()
            .gap(px(5.0))
            .font_family(theme::FONT_UI)
            .font_weight(FontWeight::MEDIUM)
            .text_size(px(10.5))
            .text_color(c(t.status_err))
            .whitespace_nowrap()
            .cursor_pointer()
            .hover(|s| s.bg(ca(t.status_err, 0x30)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.open_modal(ActiveModal::Update, window, cx);
                }),
            )
            .child(render_refresh_glyph(t.status_err))
            .child("Update Failed")
            .into_any_element(),

        UpdateStatus::Idle | UpdateStatus::UpToDate { .. } => div()
            .id("tb-update-pill")
            .h(px(21.0))
            .px(px(10.0))
            .flex_shrink_0()
            .rounded(px(theme::RADIUS_PILL))
            .bg(ca(t.bg_elevated, 0xB8))
            .border_1()
            .border_color(c(t.border_subtle))
            .flex()
            .items_center()
            .gap(px(5.0))
            .font_family(theme::FONT_UI)
            .font_weight(FontWeight::MEDIUM)
            .text_size(px(10.5))
            .text_color(c(t.text_secondary))
            .whitespace_nowrap()
            .cursor_pointer()
            .hover(|s| {
                s.bg(c(t.bg_hover))
                    .border_color(c(t.border))
                    .text_color(c(t.text_primary))
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.open_update_modal_and_check(window, cx);
                }),
            )
            .child(render_refresh_glyph(t.text_secondary))
            .child("Check Updates")
            .into_any_element(),
    }
}

fn spinner_angle_rad() -> f32 {
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed().as_secs_f32();
    elapsed * std::f32::consts::TAU * 1.15
}

fn render_spinner_glyph(color_hex: u32) -> impl IntoElement {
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
            let r = (w.min(h) * 0.5) - 1.1;

            let mut bg_ring = PathBuilder::stroke(px(1.25));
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

            let base = spinner_angle_rad();
            let sweep = std::f32::consts::TAU * 0.68;
            let arc_steps = 16;
            let mut arc = PathBuilder::stroke(px(1.35));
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
    .w(px(11.0))
    .h(px(11.0))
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

            let mut shaft = PathBuilder::stroke(px(1.35));
            shaft.move_to(point(px(x0 + 1.0), px(mid_y)));
            shaft.line_to(point(px(x0 + w - 1.5), px(mid_y)));
            if let Ok(path) = shaft.build() {
                window.paint_path(path, col);
            }

            let mut head = PathBuilder::stroke(px(1.35));
            head.move_to(point(px(x0 + w - 4.7), px(mid_y - 3.1)));
            head.line_to(point(px(x0 + w - 1.3), px(mid_y)));
            head.line_to(point(px(x0 + w - 4.7), px(mid_y + 3.1)));
            if let Ok(path) = head.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(10.5))
    .h(px(10.0))
    .flex_shrink_0()
}

fn render_refresh_glyph(color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let cx_p = x0 + w * 0.5;
            let cy_p = y0 + h * 0.5;
            let r = (w.min(h) * 0.5) - 1.2;

            let start = -0.55_f32;
            let sweep = std::f32::consts::TAU * 0.78;
            let steps = 16;
            let mut arc = PathBuilder::stroke(px(1.15));
            for i in 0..=steps {
                let a = start - (i as f32 / steps as f32) * sweep;
                let pt = point(px(cx_p + r * a.cos()), px(cy_p + r * a.sin()));
                if i == 0 {
                    arc.move_to(pt);
                } else {
                    arc.line_to(pt);
                }
            }
            if let Ok(path) = arc.build() {
                window.paint_path(path, col);
            }

            let tip_x = cx_p + r * start.cos();
            let tip_y = cy_p + r * start.sin();
            let mut head = PathBuilder::stroke(px(1.15));
            head.move_to(point(px(tip_x - 2.6), px(tip_y - 0.1)));
            head.line_to(point(px(tip_x + 0.1), px(tip_y + 0.1)));
            head.line_to(point(px(tip_x - 0.2), px(tip_y - 2.6)));
            if let Ok(path) = head.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(10.5))
    .h(px(10.5))
    .flex_shrink_0()
}
