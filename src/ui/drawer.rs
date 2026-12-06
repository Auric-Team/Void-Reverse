use std::ops::Range;

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px, uniform_list,
};

use crate::ui::modals::collect_modal_xrefs;
use crate::ui::state::{ActiveModal, BottomTab, SearchMode};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_bottom_drawer(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let tab = ws.state.bottom_tab;
    let search_mode = ws.state.search_mode;
    let height = ws.state.drawer_height.clamp(120.0, 440.0);
    let vw: f32 = window.viewport_size().width.into();
    let side_used = if ws.state.show_sidebar {
        ws.state.sidebar_width.clamp(190.0, 420.0)
    } else {
        0.0
    } + if ws.state.show_inspector {
        ws.state.inspector_width.clamp(220.0, 520.0)
    } else {
        0.0
    };
    let approx_drawer_w = if vw > 160.0 {
        (vw - side_used - 28.0).max(360.0)
    } else {
        800.0
    };
    let has_binary = ws.state.analysis.is_some();
    let arch = ws.state.analysis.as_ref().map(|a| a.image.arch.clone());
    let cur_va = ws.state.current_va;
    let entity = cx.entity().clone();
    let scroll = ws.state.bottom_scroll.clone();

    let xref_rows = if tab == BottomTab::Xrefs {
        collect_modal_xrefs(ws, cur_va, "")
    } else {
        Vec::new()
    };

    let item_count = match tab {
        BottomTab::AobSearch => {
            if search_mode == SearchMode::Aob {
                ws.state.aob_matches.len()
            } else {
                ws.state.search_results.len()
            }
        }
        BottomTab::Xrefs => xref_rows.len(),
        BottomTab::Bookmarks => ws.state.annotations.bookmarks.len(),
        BottomTab::Patches => ws.state.annotations.patches.len(),
        BottomTab::Log => ws
            .state
            .analysis
            .as_ref()
            .map(|a| a.logs.len())
            .unwrap_or(0),
        BottomTab::Console => ws.state.console_lines.len(),
    };

    let count_label = match tab {
        BottomTab::AobSearch => theme::pluralize(item_count, "match", "matches"),
        BottomTab::Xrefs => theme::pluralize(item_count, "xref", "xrefs"),
        BottomTab::Bookmarks => theme::pluralize(item_count, "bookmark", "bookmarks"),
        BottomTab::Patches => theme::pluralize(item_count, "patch", "patches"),
        BottomTab::Log | BottomTab::Console => theme::pluralize(item_count, "entry", "entries"),
    };

    let max_va = match tab {
        BottomTab::Xrefs => xref_rows
            .iter()
            .take(200)
            .map(|r| r.target_va)
            .max()
            .unwrap_or(cur_va),
        BottomTab::AobSearch if search_mode == SearchMode::Aob => ws
            .state
            .aob_matches
            .iter()
            .take(256)
            .map(|m| m.va)
            .max()
            .unwrap_or(cur_va),
        BottomTab::AobSearch => ws
            .state
            .search_results
            .iter()
            .take(256)
            .map(|r| r.va)
            .max()
            .unwrap_or(cur_va),
        BottomTab::Bookmarks => ws
            .state
            .annotations
            .bookmarks
            .iter()
            .copied()
            .max()
            .unwrap_or(cur_va),
        BottomTab::Patches => ws
            .state
            .annotations
            .patches
            .iter()
            .map(|p| p.va)
            .max()
            .unwrap_or(cur_va),
        _ => cur_va,
    };
    let va_w = theme::va_col_width(max_va, true).clamp(88.0, 134.0);

    let search_placeholder = match search_mode {
        SearchMode::Aob => format!(
            "Byte pattern (e.g. {})",
            theme::arch_aob_example(arch.as_ref())
        ),
        SearchMode::Text => "ASCII / UTF-16 string literal\u{2026}".to_string(),
        SearchMode::Immediate => "Immediate integer (e.g. 0x1000, 4096)\u{2026}".to_string(),
        SearchMode::Instruction => "Mnemonic / operand pattern (e.g. call*, ret)\u{2026}".to_string(),
    };
    let has_search_query = !ws.state.aob_input.value.trim().is_empty();
    let can_scan = has_binary && has_search_query && !ws.state.aob_scanning;
    let has_patches = !ws.state.annotations.patches.is_empty();
    let has_console_cmd = !ws.state.console_input.value.trim().is_empty();

    let mut root = div()
        .h(px(height))
        .flex_shrink_0()
        .w_full()
        .bg(c(t.bg_panel))
        .flex()
        .flex_col()
        .overflow_hidden()
        // Row 1: Tab header bar with flush active bottom underline
        .child(
            div()
                .h(px(28.0))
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
                .child(
                    div()
                        .h_full()
                        .flex()
                        .items_center()
                        .gap(px(1.0))
                        .min_w_0()
                        .overflow_hidden()
                        .children(BottomTab::ALL.iter().enumerate().map(|(i, &bt)| {
                            let active = bt == tab;
                            div()
                                .id(("bot-tab", i))
                                .h_full()
                                .px(px(10.0))
                                .bg(if active {
                                    c(t.bg_panel)
                                } else {
                                    ca(t.bg_surface, 0)
                                })
                                .border_b_2()
                                .border_color(if active {
                                    c(t.accent)
                                } else {
                                    ca(t.border, 0)
                                })
                                .flex()
                                .items_center()
                                .font_family(theme::FONT_UI)
                                .font_weight(if active {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_size(px(10.5))
                                .text_color(if active {
                                    c(t.text_primary)
                                } else {
                                    c(t.text_secondary)
                                })
                                .whitespace_nowrap()
                                .cursor_pointer()
                                .hover(|s| {
                                    s.bg(if active {
                                        c(t.bg_panel)
                                    } else {
                                        c(t.bg_hover)
                                    })
                                    .text_color(c(t.text_primary))
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        if this.state.bottom_tab != bt {
                                            this.state.bottom_tab = bt;
                                            if bt == BottomTab::Console {
                                                let last =
                                                    this.state.console_lines.len().saturating_sub(1);
                                                this.state.bottom_scroll.scroll_to_item(
                                                    last,
                                                    gpui::ScrollStrategy::Bottom,
                                                );
                                            } else {
                                                this.state
                                                    .bottom_scroll
                                                    .scroll_to_item(0, gpui::ScrollStrategy::Top);
                                            }
                                            cx.notify();
                                        }
                                    }),
                                )
                                .child(bt.label())
                        })),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .whitespace_nowrap()
                                .child(count_label),
                        )
                        .when(tab == BottomTab::Console && item_count > 0, |d| {
                            d.child(
                                div()
                                    .id("drawer-console-clear")
                                    .h(px(19.0))
                                    .px(px(6.0))
                                    .rounded(px(theme::RADIUS_CONTROL))
                                    .flex()
                                    .items_center()
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(9.5))
                                    .text_color(c(t.text_muted))
                                    .cursor_pointer()
                                    .hover(|s| {
                                        s.bg(c(t.bg_hover)).text_color(c(t.text_primary))
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.state.console_lines.clear();
                                            cx.notify();
                                        }),
                                    )
                                    .child("Clear"),
                            )
                        })
                        .child(
                            div()
                                .id("drawer-close-btn")
                                .w(px(20.0))
                                .h(px(20.0))
                                .rounded(px(theme::RADIUS_CONTROL))
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.state.show_bottom = false;
                                        cx.notify();
                                    }),
                                )
                                .child(theme::render_close_x_glyph(9.0, t.text_muted)),
                        ),
                ),
        );

    // Row 2: Contextual top sub-toolbar for Search and Patches (Console input is pinned at BOTTOM)
    match tab {
        BottomTab::AobSearch => {
            root = root.child(
                div()
                    .h(px(32.0))
                    .flex_shrink_0()
                    .w_full()
                    .px(px(8.0))
                    .bg(c(t.bg_panel))
                    .border_b_1()
                    .border_color(c(t.border_subtle))
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex_shrink_0()
                            .p(px(1.5))
                            .flex()
                            .items_center()
                            .gap(px(1.0))
                            .bg(c(t.bg_base))
                            .border_1()
                            .border_color(c(t.border))
                            .rounded(px(theme::RADIUS_CONTROL))
                            .children(SearchMode::ALL.iter().enumerate().map(|(i, &sm)| {
                                let active = search_mode == sm;
                                let short_lbl = match sm {
                                    SearchMode::Aob => "AOB",
                                    SearchMode::Text => "Text",
                                    SearchMode::Immediate => "Imm",
                                    SearchMode::Instruction => "Insn",
                                };
                                div()
                                    .id(("srch-mode", i))
                                    .px(px(7.5))
                                    .py(px(2.0))
                                    .rounded(px(2.5))
                                    .bg(if active {
                                        c(t.accent_dim)
                                    } else {
                                        ca(t.bg_base, 0)
                                    })
                                    .font_family(theme::FONT_UI)
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_size(px(9.5))
                                    .text_color(if active {
                                        c(t.accent)
                                    } else {
                                        c(t.text_secondary)
                                    })
                                    .cursor_pointer()
                                    .hover(|s| {
                                        s.bg(if active {
                                            ca(t.accent, 0x33)
                                        } else {
                                            c(t.bg_hover)
                                        })
                                        .text_color(c(t.text_primary))
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _ev, _w, cx| {
                                            if this.state.search_mode != sm {
                                                this.state.search_mode = sm;
                                                this.state.search_results.clear();
                                                this.state
                                                    .bottom_scroll
                                                    .scroll_to_item(0, gpui::ScrollStrategy::Top);
                                                cx.notify();
                                            }
                                        }),
                                    )
                                    .child(short_lbl)
                            })),
                    )
                    .child(div().flex_1().min_w_0().child(
                        ws.state.aob_input.render_interactive(
                            "aob-bar-input",
                            Some(search_placeholder),
                            window,
                            cx,
                            |this, click_x, shift, w, cx| {
                                this.state.aob_input.focus.focus(w);
                                this.state.aob_input.set_cursor_from_click_x(click_x, shift);
                                cx.notify();
                            },
                        ),
                    ))
                    .when(!ws.state.aob_input.value.is_empty(), |d| {
                        d.child(
                            div()
                                .id("aob-clear-btn")
                                .w(px(21.0))
                                .h(px(21.0))
                                .flex_shrink_0()
                                .rounded(px(theme::RADIUS_CONTROL))
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, w, cx| {
                                        this.state.aob_input.clear();
                                        this.state.aob_matches.clear();
                                        this.state.search_results.clear();
                                        this.state.aob_input.focus.focus(w);
                                        cx.notify();
                                    }),
                                )
                                .child(theme::render_close_x_glyph(8.5, t.text_muted)),
                        )
                    })
                    .child(drawer_btn(
                        "aob-run-btn",
                        if ws.state.aob_scanning {
                            "Scanning\u{2026}"
                        } else {
                            "Scan"
                        },
                        true,
                        can_scan,
                        cx.listener(|this, _ev, _w, cx| {
                            let q = this.state.aob_input.value.clone();
                            if !q.trim().is_empty() && !this.state.aob_scanning {
                                this.run_drawer_search(q, cx);
                            }
                        }),
                    )),
            );
        }
        BottomTab::Patches => {
            let hint_chars = (((approx_drawer_w - 170.0).max(80.0)) / 5.4) as usize;
            let hint_text = theme::truncate_ellipsis(
                "Live patches immediately update Disasm, CFG, Decompile, and Hex views.",
                hint_chars.max(18),
            );
            root = root.child(
                div()
                    .h(px(30.0))
                    .flex_shrink_0()
                    .w_full()
                    .px(px(10.0))
                    .bg(c(t.bg_panel))
                    .border_b_1()
                    .border_color(c(t.border_subtle))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .font_family(theme::FONT_UI)
                            .text_size(px(10.0))
                            .text_color(c(t.text_muted))
                            .child(hint_text),
                    )
                    .child(drawer_btn(
                        "pat-export-btn",
                        "Export Patched Binary",
                        has_patches,
                        has_patches,
                        cx.listener(|this, _ev, _w, cx| {
                            if !this.state.annotations.patches.is_empty() {
                                this.export_patched_binary(cx);
                            }
                        }),
                    )),
            );
        }
        _ => {}
    }

    // Optional column header bar for tabular views when rows are present
    if item_count > 0
        && let Some(hdr) = render_table_header(tab, search_mode, va_w)
    {
        root = root.child(hdr);
    }

    // Virtualized content body
    root = root.child(if item_count == 0 {
        div()
            .flex_1()
            .min_h_0()
            .px(px(16.0))
            .flex()
            .items_center()
            .justify_center()
            .font_family(theme::FONT_UI)
            .text_size(px(11.0))
            .text_color(c(t.text_muted))
            .child(match tab {
                BottomTab::Console => "Type help below to list interactive analysis commands.",
                BottomTab::AobSearch if !has_binary => "Open a binary to search patterns, strings, or instructions.",
                BottomTab::AobSearch => "Enter a byte pattern, string, immediate, or mnemonic above and press Enter.",
                BottomTab::Xrefs => "No cross-references at the current address.",
                BottomTab::Bookmarks => "No bookmarks yet \u{2014} press B or click Mark in the Inspector.",
                BottomTab::Patches => "No byte patches recorded yet.",
                BottomTab::Log => "No analysis log entries.",
            })
            .into_any_element()
    } else if tab == BottomTab::Xrefs {
        let total_xrefs = xref_rows.len();
        let max_shown = 200usize;
        let remaining = total_xrefs.saturating_sub(max_shown);
        let detail_chars = (((approx_drawer_w - 34.0 - 38.0 - va_w - 180.0 - 50.0).max(80.0)) / 6.3)
            as usize;
        div()
            .id("drawer-xrefs-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .children(xref_rows.into_iter().take(max_shown).enumerate().map(|(i, r)| {
                let target = r.target_va;
                let ctx_trim = r.context.trim();
                let det_trim = r.detail.trim();
                let duplicate_detail = det_trim.is_empty() || det_trim == ctx_trim;
                let ctx_disp = theme::truncate_ellipsis(ctx_trim, 27);
                let det_disp = if duplicate_detail {
                    "\u{2014}".to_string()
                } else {
                    theme::truncate_ellipsis(det_trim, detail_chars.max(12))
                };
                div()
                    .id(("dr-xr-row", i))
                    .h(px(21.0))
                    .px(px(10.0))
                    .bg(if i % 2 == 1 {
                        c(t.bg_row_alt)
                    } else {
                        c(t.bg_panel)
                    })
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .font_family(theme::FONT_MONO)
                    .text_size(px(10.5))
                    .cursor_pointer()
                    .hover(|s| s.bg(c(t.bg_hover)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev, _w, cx| {
                            this.jump_to_va(target, true, cx);
                        }),
                    )
                    .child(
                        div()
                            .w(px(34.0))
                            .flex_shrink_0()
                            .font_family(theme::FONT_UI)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(9.0))
                            .text_color(if r.dir == "TO" {
                                c(t.accent_warm)
                            } else {
                                c(t.accent)
                            })
                            .child(r.dir),
                    )
                    .child(
                        div()
                            .w(px(38.0))
                            .py(px(0.5))
                            .flex_shrink_0()
                            .text_center()
                            .rounded(px(theme::RADIUS_BADGE))
                            .bg(ca(r.kind_col, 0x22))
                            .text_size(px(8.5))
                            .text_color(c(r.kind_col))
                            .child(r.kind_label),
                    )
                    .child(
                        div()
                            .w(px(va_w))
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_color(c(t.syn_address))
                            .child(theme::format_va(target, true)),
                    )
                    .child(
                        div()
                            .w(px(180.0))
                            .flex_shrink_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(c(t.syn_symbol))
                            .child(ctx_disp),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(if duplicate_detail {
                                c(t.text_muted)
                            } else {
                                c(t.text_secondary)
                            })
                            .child(det_disp),
                    )
            }))
            .when(remaining > 0 && has_binary, |col| {
                col.child(
                    div()
                        .id("dr-xr-more")
                        .h(px(23.0))
                        .px(px(10.0))
                        .border_t_1()
                        .border_color(c(t.border_subtle))
                        .flex()
                        .items_center()
                        .font_family(theme::FONT_UI)
                        .text_size(px(9.5))
                        .text_color(c(t.accent))
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, window, cx| {
                                this.open_modal(ActiveModal::Xrefs(cur_va), window, cx);
                            }),
                        )
                        .child(format!(
                            "Showing first {max_shown} of {total_xrefs} references \u{2014} click to view all\u{2026}"
                        )),
                )
            })
            .into_any_element()
    } else {
        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_hidden()
            .child(
                uniform_list("bottom-list", item_count, move |range: Range<usize>, _w, cx| {
                    let t = theme::p();
                    let mut rows = Vec::with_capacity(range.len());
                    let ws_ref = entity.read(cx);
                    let s = &ws_ref.state;
                    for idx in range {
                        let e_click = entity.clone();
                        let row_bg = if idx % 2 == 1 {
                            c(t.bg_row_alt)
                        } else {
                            c(t.bg_panel)
                        };
                        match s.bottom_tab {
                            BottomTab::AobSearch if s.search_mode == SearchMode::Aob => {
                                let Some(m) = s.aob_matches.get(idx) else {
                                    continue;
                                };
                                let va = m.va;
                                let bytes_raw: String = m
                                    .matched_bytes
                                    .iter()
                                    .take(20)
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let tail_chars = (((approx_drawer_w - va_w - 90.0 - 180.0 - 40.0)
                                    .max(60.0))
                                    / 6.3) as usize;
                                let bytes_preview =
                                    theme::truncate_ellipsis(&bytes_raw, tail_chars.max(12));
                                let sec_disp = theme::truncate_ellipsis(&m.section, 13);
                                let fn_raw = m
                                    .function_va
                                    .and_then(|fv| s.resolve_name_at_va(fv))
                                    .unwrap_or_else(|| "\u{2014}".to_string());
                                let fn_is_empty = m.function_va.is_none();
                                let fn_name = theme::truncate_ellipsis(&fn_raw, 27);
                                rows.push(
                                    div()
                                        .id(("aob-row", idx))
                                        .h(px(21.0))
                                        .px(px(10.0))
                                        .bg(row_bg)
                                        .flex()
                                        .items_center()
                                        .gap(px(10.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(t.bg_hover)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_click.update(cx, |this, cx| {
                                                this.jump_to_va(va, true, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .w(px(va_w))
                                                .flex_shrink_0()
                                                .whitespace_nowrap()
                                                .text_color(c(t.syn_address))
                                                .child(theme::format_va(va, true)),
                                        )
                                        .child(
                                            div()
                                                .w(px(90.0))
                                                .flex_shrink_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(c(t.syn_string))
                                                .child(sec_disp),
                                        )
                                        .child(
                                            div()
                                                .w(px(180.0))
                                                .flex_shrink_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(if fn_is_empty {
                                                    c(t.text_muted)
                                                } else {
                                                    c(t.syn_symbol)
                                                })
                                                .child(fn_name),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(c(t.text_secondary))
                                                .child(bytes_preview),
                                        )
                                        .into_any_element(),
                                );
                            }
                            BottomTab::AobSearch => {
                                let Some(r) = s.search_results.get(idx) else {
                                    continue;
                                };
                                let va = r.va;
                                let fn_disp = theme::truncate_ellipsis(&r.func_name, 26);
                                let tail_chars = (((approx_drawer_w - 40.0 - va_w - 170.0 - 40.0)
                                    .max(60.0))
                                    / 6.3) as usize;
                                let preview_disp =
                                    theme::truncate_ellipsis(&r.preview, tail_chars.max(12));
                                rows.push(
                                    div()
                                        .id(("srch-row", idx))
                                        .h(px(21.0))
                                        .px(px(10.0))
                                        .bg(row_bg)
                                        .flex()
                                        .items_center()
                                        .gap(px(10.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(t.bg_hover)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_click.update(cx, |this, cx| {
                                                this.jump_to_va(va, true, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .w(px(40.0))
                                                .py(px(0.5))
                                                .flex_shrink_0()
                                                .text_center()
                                                .rounded(px(theme::RADIUS_BADGE))
                                                .bg(ca(t.accent, 0x20))
                                                .text_size(px(8.5))
                                                .text_color(c(t.accent))
                                                .child(r.tag),
                                        )
                                        .child(
                                            div()
                                                .w(px(va_w))
                                                .flex_shrink_0()
                                                .whitespace_nowrap()
                                                .text_color(c(t.syn_address))
                                                .child(theme::format_va(va, true)),
                                        )
                                        .child(
                                            div()
                                                .w(px(170.0))
                                                .flex_shrink_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(c(t.syn_symbol))
                                                .child(fn_disp),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(c(t.text_secondary))
                                                .child(preview_disp),
                                        )
                                        .into_any_element(),
                                );
                            }
                            BottomTab::Bookmarks => {
                                let Some(&va) = s.annotations.bookmarks.get(idx) else {
                                    continue;
                                };
                                let raw_name = s
                                    .resolve_name_at_va(va)
                                    .unwrap_or_else(|| theme::format_va(va, true));
                                let name = theme::truncate_ellipsis(&raw_name, 27);
                                let raw_cmt = s
                                    .annotations
                                    .comments
                                    .get(&va)
                                    .map(|x| x.trim())
                                    .unwrap_or("");
                                let cmt_chars = (((approx_drawer_w - va_w - 180.0 - 92.0)
                                    .max(60.0))
                                    / 6.3) as usize;
                                let cmt_disp = if raw_cmt.is_empty() {
                                    "\u{2014}".to_string()
                                } else {
                                    theme::truncate_ellipsis(raw_cmt, cmt_chars.max(10))
                                };
                                let e_del = entity.clone();
                                rows.push(
                                    div()
                                        .id(("bm-row", idx))
                                        .h(px(22.0))
                                        .px(px(10.0))
                                        .bg(row_bg)
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(8.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(t.bg_hover)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_click.update(cx, |this, cx| {
                                                this.jump_to_va(va, true, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(10.0))
                                                .min_w_0()
                                                .flex_1()
                                                .child(
                                                    div()
                                                        .w(px(va_w))
                                                        .flex_shrink_0()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.syn_address))
                                                        .child(theme::format_va(va, true)),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(180.0))
                                                        .flex_shrink_0()
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.syn_symbol))
                                                        .child(name),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_color(if raw_cmt.is_empty() {
                                                            c(t.text_muted)
                                                        } else {
                                                            c(t.syn_comment)
                                                        })
                                                        .child(cmt_disp),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id(("bm-del", idx))
                                                .flex_shrink_0()
                                                .px(px(6.5))
                                                .py(px(1.5))
                                                .rounded(px(theme::RADIUS_CONTROL))
                                                .bg(c(t.bg_elevated))
                                                .border_1()
                                                .border_color(c(t.border_subtle))
                                                .font_family(theme::FONT_UI)
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_size(px(9.0))
                                                .text_color(c(t.text_secondary))
                                                .cursor_pointer()
                                                .hover(|st| {
                                                    st.bg(ca(t.status_err, 0x22))
                                                        .border_color(ca(t.status_err, 0x80))
                                                        .text_color(c(t.status_err))
                                                })
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    move |_ev, _w, cx| {
                                                        cx.stop_propagation();
                                                        e_del.update(cx, |this, cx| {
                                                            this.toggle_bookmark(va, cx);
                                                        });
                                                    },
                                                )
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
                                let orig_raw = p
                                    .original
                                    .iter()
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let pat_raw = p
                                    .patched
                                    .iter()
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let side_chars = ((((approx_drawer_w - va_w - 110.0) * 0.45)
                                    .max(48.0))
                                    / 6.3) as usize;
                                let orig = theme::truncate_ellipsis(&orig_raw, side_chars.max(8));
                                let pat = theme::truncate_ellipsis(&pat_raw, side_chars.max(8));
                                let e_rev = entity.clone();
                                rows.push(
                                    div()
                                        .id(("pat-row", idx))
                                        .h(px(22.0))
                                        .px(px(10.0))
                                        .bg(row_bg)
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap(px(8.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(t.bg_hover)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_click.update(cx, |this, cx| {
                                                this.jump_to_va(va, true, cx);
                                            });
                                        })
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(10.0))
                                                .min_w_0()
                                                .flex_1()
                                                .overflow_hidden()
                                                .child(
                                                    div()
                                                        .w(px(va_w))
                                                        .flex_shrink_0()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.syn_address))
                                                        .child(theme::format_va(va, true)),
                                                )
                                                .child(
                                                    div()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.status_err))
                                                        .child(orig),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(c(t.text_muted))
                                                        .child("\u{2192}"),
                                                )
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.status_ok))
                                                        .child(pat),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .id(("pat-rev", idx))
                                                .flex_shrink_0()
                                                .px(px(6.5))
                                                .py(px(1.5))
                                                .rounded(px(theme::RADIUS_CONTROL))
                                                .bg(c(t.bg_elevated))
                                                .border_1()
                                                .border_color(c(t.border_subtle))
                                                .font_family(theme::FONT_UI)
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_size(px(9.0))
                                                .text_color(c(t.status_warn))
                                                .cursor_pointer()
                                                .hover(|st| {
                                                    st.bg(ca(t.status_warn, 0x22))
                                                        .border_color(ca(t.status_warn, 0x80))
                                                })
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    move |_ev, _w, cx| {
                                                        cx.stop_propagation();
                                                        e_rev.update(cx, |this, cx| {
                                                            this.revert_patch(idx, cx);
                                                        });
                                                    },
                                                )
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
                                let lvl_upper = l.level.to_ascii_uppercase();
                                let lvl_col = if lvl_upper.contains("ERR") {
                                    t.status_err
                                } else if lvl_upper.contains("WARN") {
                                    t.status_warn
                                } else if lvl_upper.contains("OK") || lvl_upper.contains("DONE") {
                                    t.status_ok
                                } else {
                                    t.accent
                                };
                                let msg_chars = (((approx_drawer_w - 60.0 - 46.0 - 30.0)
                                    .max(80.0))
                                    / 6.0) as usize;
                                let msg_disp =
                                    theme::truncate_ellipsis(&l.message, msg_chars.max(16));
                                rows.push(
                                    div()
                                        .id(("log-row", idx))
                                        .h(px(20.0))
                                        .px(px(10.0))
                                        .bg(row_bg)
                                        .flex()
                                        .items_center()
                                        .gap(px(10.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .child(
                                            div()
                                                .w(px(60.0))
                                                .flex_shrink_0()
                                                .whitespace_nowrap()
                                                .text_color(c(t.text_muted))
                                                .child(format!("+{}ms", l.timestamp_ms)),
                                        )
                                        .child(
                                            div()
                                                .w(px(46.0))
                                                .flex_shrink_0()
                                                .whitespace_nowrap()
                                                .text_color(c(lvl_col))
                                                .child(l.level.clone()),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_color(c(t.text_secondary))
                                                .child(msg_disp),
                                        )
                                        .into_any_element(),
                                );
                            }
                            BottomTab::Console => {
                                let Some(cl) = s.console_lines.get(idx) else {
                                    continue;
                                };
                                let line_chars = ((approx_drawer_w.max(120.0)) / 6.3) as usize;
                                let line_disp =
                                    theme::truncate_ellipsis(&cl.text, line_chars.max(24));
                                rows.push(
                                    div()
                                        .id(("con-row", idx))
                                        .h(px(20.0))
                                        .px(px(10.0))
                                        .bg(row_bg)
                                        .flex()
                                        .items_center()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .text_color(if cl.is_err {
                                            c(t.status_err)
                                        } else if cl.is_cmd {
                                            c(t.accent)
                                        } else {
                                            c(t.text_secondary)
                                        })
                                        .child(line_disp)
                                        .into_any_element(),
                                );
                            }
                            BottomTab::Xrefs => {}
                        }
                    }
                    rows
                })
                .track_scroll(scroll)
                .size_full(),
            )
            .into_any_element()
    });

    // Pinned bottom input prompt for Console tab (terminal convention)
    if tab == BottomTab::Console {
        root = root.child(
            div()
                .h(px(32.0))
                .flex_shrink_0()
                .w_full()
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_t_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .flex_shrink_0()
                        .font_family(theme::FONT_MONO)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(11.0))
                        .text_color(c(t.accent))
                        .child(">"),
                )
                .child(div().flex_1().min_w_0().child(
                    ws.state.console_input.render_interactive(
                        "console-cmd-input",
                        Some("Enter command (help, funcs, xrefs, seek 0x\u{2026})".to_string()),
                        window,
                        cx,
                        |this, click_x, shift, w, cx| {
                            this.state.console_input.focus.focus(w);
                            this.state.console_input.set_cursor_from_click_x(click_x, shift);
                            cx.notify();
                        },
                    ),
                ))
                .child(drawer_btn(
                    "console-exec-btn",
                    "Run",
                    has_console_cmd,
                    has_console_cmd,
                    cx.listener(|this, _ev, w, cx| {
                        let cmd = this.state.console_input.value.clone();
                        if !cmd.trim().is_empty() {
                            this.state.console_input.clear();
                            this.execute_console_command(&cmd, cx);
                            let last = this.state.console_lines.len().saturating_sub(1);
                            this.state
                                .bottom_scroll
                                .scroll_to_item(last, gpui::ScrollStrategy::Bottom);
                            this.state.console_input.focus.focus(w);
                        }
                    }),
                )),
        );
    }

    root
}

fn render_table_header(
    tab: BottomTab,
    search_mode: SearchMode,
    va_w: f32,
) -> Option<gpui::AnyElement> {
    let t = theme::p();
    let base = || {
        div()
            .h(px(20.0))
            .flex_shrink_0()
            .w_full()
            .px(px(10.0))
            .bg(c(t.bg_surface))
            .border_b_1()
            .border_color(c(t.border_subtle))
            .flex()
            .items_center()
            .gap(px(10.0))
            .font_family(theme::FONT_UI)
            .font_weight(FontWeight::MEDIUM)
            .text_size(px(9.5))
            .text_color(c(t.text_muted))
    };

    let row = match tab {
        BottomTab::Xrefs => base()
            .child(div().w(px(34.0)).flex_shrink_0().child("Dir"))
            .child(div().w(px(38.0)).flex_shrink_0().text_center().child("Kind"))
            .child(div().w(px(va_w)).flex_shrink_0().child("Address"))
            .child(div().w(px(180.0)).flex_shrink_0().child("Function"))
            .child(div().flex_1().min_w_0().child("Detail"))
            .into_any_element(),
        BottomTab::AobSearch if search_mode == SearchMode::Aob => base()
            .child(div().w(px(va_w)).flex_shrink_0().child("Address"))
            .child(div().w(px(90.0)).flex_shrink_0().child("Section"))
            .child(div().w(px(180.0)).flex_shrink_0().child("Function"))
            .child(div().flex_1().min_w_0().child("Matched Bytes"))
            .into_any_element(),
        BottomTab::AobSearch => base()
            .child(div().w(px(40.0)).flex_shrink_0().text_center().child("Tag"))
            .child(div().w(px(va_w)).flex_shrink_0().child("Address"))
            .child(div().w(px(170.0)).flex_shrink_0().child("Function"))
            .child(div().flex_1().min_w_0().child("Preview"))
            .into_any_element(),
        BottomTab::Bookmarks => base()
            .child(div().w(px(va_w)).flex_shrink_0().child("Address"))
            .child(div().w(px(180.0)).flex_shrink_0().child("Symbol"))
            .child(div().flex_1().min_w_0().child("Comment"))
            .into_any_element(),
        BottomTab::Patches => base()
            .child(div().w(px(va_w)).flex_shrink_0().child("Address"))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child("Original \u{2192} Patched"),
            )
            .into_any_element(),
        BottomTab::Log => base()
            .child(div().w(px(60.0)).flex_shrink_0().child("Time"))
            .child(div().w(px(46.0)).flex_shrink_0().child("Level"))
            .child(div().flex_1().min_w_0().child("Message"))
            .into_any_element(),
        BottomTab::Console => return None,
    };

    Some(row)
}

fn drawer_btn(
    id: &'static str,
    label: &'static str,
    accent: bool,
    enabled: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    let use_accent = accent && enabled;
    div()
        .id(id)
        .flex_shrink_0()
        .h(px(22.0))
        .px(px(9.0))
        .rounded(px(theme::RADIUS_CONTROL))
        .bg(if use_accent {
            c(t.accent_dim)
        } else if enabled {
            c(t.bg_elevated)
        } else {
            c(t.bg_surface)
        })
        .border_1()
        .border_color(if use_accent {
            ca(t.accent, 0xB8)
        } else if enabled {
            c(t.border)
        } else {
            c(t.border_subtle)
        })
        .flex()
        .items_center()
        .justify_center()
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(10.0))
        .text_color(if use_accent {
            c(t.accent)
        } else if enabled {
            c(t.text_secondary)
        } else {
            c(t.text_muted)
        })
        .whitespace_nowrap()
        .when(enabled, |btn| {
            btn.cursor_pointer()
                .hover(|s| {
                    s.bg(if use_accent {
                        ca(t.accent, 0x36)
                    } else {
                        c(t.bg_hover)
                    })
                    .text_color(c(t.text_primary))
                })
                .on_mouse_down(MouseButton::Left, on_click)
        })
        .when(!enabled, |btn| btn.opacity(0.6).cursor_default())
        .child(label)
}
