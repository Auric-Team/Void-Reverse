use std::ops::Range;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, px, uniform_list,
};

use crate::ui::modals::collect_modal_xrefs;
use crate::ui::state::{BottomTab, SearchMode};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_bottom_drawer(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let tab = ws.state.bottom_tab;
    let height = ws.state.drawer_height.clamp(120.0, 440.0);
    let entity = cx.entity().clone();
    let scroll = ws.state.bottom_scroll.clone();

    let xref_rows = if tab == BottomTab::Xrefs {
        collect_modal_xrefs(ws, ws.state.current_va, "")
    } else {
        Vec::new()
    };

    let item_count = match tab {
        BottomTab::AobSearch => {
            if ws.state.search_mode == SearchMode::Aob {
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

    div()
        .h(px(height))
        .flex_shrink_0()
        .w_full()
        .bg(c(t.bg_panel))
        .flex()
        .flex_col()
        .overflow_hidden()
        // Row 1: Tab header bar (clean, uncluttered, never overflows)
        .child(
            div()
                .h(px(26.0))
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
                        .flex()
                        .items_center()
                        .gap(px(2.0))
                        .children(BottomTab::ALL.iter().enumerate().map(|(i, &bt)| {
                            let active = bt == tab;
                            div()
                                .id(("bot-tab", i))
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(2.0))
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
                                .text_size(px(10.5))
                                .text_color(if active {
                                    c(t.text_primary)
                                } else {
                                    c(t.text_secondary)
                                })
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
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
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!("{item_count} entries")),
                        )
                        .child(
                            div()
                                .id("drawer-close-btn")
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(px(2.0))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.state.show_bottom = false;
                                        cx.notify();
                                    }),
                                )
                                .child("x"),
                        ),
                ),
        )
        // Row 2: Dedicated contextual sub-toolbar (so mode switcher + input + Scan NEVER clip!)
        .child(match tab {
            BottomTab::AobSearch => div()
                .h(px(30.0))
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
                        .flex()
                        .items_center()
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border))
                        .rounded(px(2.0))
                        .children(SearchMode::ALL.iter().enumerate().map(|(i, &sm)| {
                            let active = ws.state.search_mode == sm;
                            let short_lbl = match sm {
                                SearchMode::Aob => "AOB",
                                SearchMode::Text => "Text",
                                SearchMode::Immediate => "Imm",
                                SearchMode::Instruction => "Insn",
                            };
                            div()
                                .id(("srch-mode", i))
                                .px(px(7.0))
                                .py(px(2.0))
                                .bg(if active {
                                    c(t.accent_dim)
                                } else {
                                    ca(t.bg_base, 0)
                                })
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(if active {
                                    c(t.accent)
                                } else {
                                    c(t.text_muted)
                                })
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        this.state.search_mode = sm;
                                        cx.notify();
                                    }),
                                )
                                .child(short_lbl)
                        })),
                )
                .child(div().flex_1().min_w_0().child(ws.state.aob_input.render(
                    "aob-bar-input",
                    window,
                    cx,
                    |this, w, cx| {
                        this.state.aob_input.focus.focus(w);
                        cx.notify();
                    },
                )))
                .child(drawer_btn(
                    "aob-run-btn",
                    if ws.state.aob_scanning {
                        "Scanning..."
                    } else {
                        "Scan"
                    },
                    true,
                    cx.listener(|this, _ev, _w, cx| {
                        let q = this.state.aob_input.value.clone();
                        if !q.trim().is_empty() {
                            this.run_drawer_search(q, cx);
                        }
                    }),
                ))
                .into_any_element(),
            BottomTab::Patches => div()
                .h(px(28.0))
                .flex_shrink_0()
                .w_full()
                .px(px(8.0))
                .bg(c(t.bg_panel))
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child("Live patches update Disasm, CFG, Decompile, and Hex views"),
                )
                .child(drawer_btn(
                    "pat-export-btn",
                    "Export Patched Binary",
                    !ws.state.annotations.patches.is_empty(),
                    cx.listener(|this, _ev, _w, cx| this.export_patched_binary(cx)),
                ))
                .into_any_element(),
            BottomTab::Console => div()
                .h(px(30.0))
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
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .text_color(c(t.accent))
                        .child(">"),
                )
                .child(div().flex_1().min_w_0().child(ws.state.console_input.render(
                    "console-cmd-input",
                    window,
                    cx,
                    |this, w, cx| {
                        this.state.console_input.focus.focus(w);
                        cx.notify();
                    },
                )))
                .child(drawer_btn(
                    "console-exec-btn",
                    "Exec",
                    true,
                    cx.listener(|this, _ev, _w, cx| {
                        let cmd = this.state.console_input.value.clone();
                        this.state.console_input.clear();
                        this.execute_console_command(&cmd, cx);
                    }),
                ))
                .into_any_element(),
            _ => div().h(px(0.0)).into_any_element(),
        })
        // Virtualized content body
        .child(if item_count == 0 {
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .items_center()
                .justify_center()
                .font_family(theme::FONT_MONO)
                .text_size(px(11.0))
                .text_color(c(t.text_muted))
                .child(match tab {
                    BottomTab::Console => "Type `help` to list interactive analysis commands",
                    BottomTab::AobSearch => "Enter pattern / text / immediate / mnemonic and press Enter",
                    _ => "No entries",
                })
                .into_any_element()
        } else if tab == BottomTab::Xrefs {
            div()
                .id("drawer-xrefs-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .children(xref_rows.into_iter().take(200).enumerate().map(|(i, r)| {
                    let target = r.target_va;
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
                                .w(px(36.0))
                                .text_center()
                                .rounded(px(1.5))
                                .bg(ca(r.kind_col, 0x20))
                                .text_size(px(9.0))
                                .text_color(c(r.kind_col))
                                .child(r.kind_label),
                        )
                        .child(
                            div()
                                .w(px(78.0))
                                .text_color(c(t.syn_address))
                                .child(format!("0x{target:08x}")),
                        )
                        .child(
                            div()
                                .w(px(180.0))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.syn_symbol))
                                .child(r.context),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.text_secondary))
                                .child(r.detail),
                        )
                }))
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
                                    let bytes_preview: String = m
                                        .matched_bytes
                                        .iter()
                                        .take(16)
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
                                                    .w(px(80.0))
                                                    .flex_shrink_0()
                                                    .text_color(c(t.syn_address))
                                                    .child(format!("0x{va:08x}")),
                                            )
                                            .child(
                                                div()
                                                    .w(px(90.0))
                                                    .flex_shrink_0()
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .whitespace_nowrap()
                                                    .text_color(c(t.syn_string))
                                                    .child(m.section.clone()),
                                            )
                                            .child(
                                                div()
                                                    .w(px(180.0))
                                                    .flex_shrink_0()
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .whitespace_nowrap()
                                                    .text_color(c(t.syn_symbol))
                                                    .child(fn_name),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .overflow_hidden()
                                                    .text_ellipsis()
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
                                                    .w(px(36.0))
                                                    .flex_shrink_0()
                                                    .text_size(px(9.0))
                                                    .text_color(c(t.accent))
                                                    .child(r.tag),
                                            )
                                            .child(
                                                div()
                                                    .w(px(80.0))
                                                    .flex_shrink_0()
                                                    .text_color(c(t.syn_address))
                                                    .child(format!("0x{va:08x}")),
                                            )
                                            .child(
                                                div()
                                                    .w(px(170.0))
                                                    .flex_shrink_0()
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .whitespace_nowrap()
                                                    .text_color(c(t.syn_symbol))
                                                    .child(r.func_name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .whitespace_nowrap()
                                                    .text_color(c(t.text_secondary))
                                                    .child(r.preview.clone()),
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
                                    let cmt = s
                                        .annotations
                                        .comments
                                        .get(&va)
                                        .cloned()
                                        .unwrap_or_default();
                                    let e_del = entity.clone();
                                    rows.push(
                                        div()
                                            .id(("bm-row", idx))
                                            .h(px(21.0))
                                            .px(px(10.0))
                                            .bg(row_bg)
                                            .flex()
                                            .items_center()
                                            .justify_between()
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
                                                            .w(px(80.0))
                                                            .flex_shrink_0()
                                                            .text_color(c(t.syn_address))
                                                            .child(format!("0x{va:08x}")),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(c(t.syn_symbol))
                                                            .child(name),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .overflow_hidden()
                                                            .text_ellipsis()
                                                            .whitespace_nowrap()
                                                            .text_color(c(t.syn_comment))
                                                            .child(cmt),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id(("bm-del", idx))
                                                    .px(px(6.0))
                                                    .rounded(px(2.0))
                                                    .bg(c(t.bg_elevated))
                                                    .text_size(px(9.5))
                                                    .text_color(c(t.text_muted))
                                                    .hover(|st| st.text_color(c(t.status_err)))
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
                                            .h(px(21.0))
                                            .px(px(10.0))
                                            .bg(row_bg)
                                            .flex()
                                            .items_center()
                                            .justify_between()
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
                                                    .child(
                                                        div()
                                                            .w(px(80.0))
                                                            .text_color(c(t.syn_address))
                                                            .child(format!("0x{va:08x}")),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(c(t.status_err))
                                                            .child(orig),
                                                    )
                                                    .child(div().text_color(c(t.text_muted)).child("->"))
                                                    .child(
                                                        div()
                                                            .text_color(c(t.status_ok))
                                                            .child(pat),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id(("pat-rev", idx))
                                                    .px(px(6.0))
                                                    .rounded(px(2.0))
                                                    .bg(c(t.bg_elevated))
                                                    .text_size(px(9.5))
                                                    .text_color(c(t.status_warn))
                                                    .hover(|st| st.bg(c(t.bg_hover)))
                                                    .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                                        cx.stop_propagation();
                                                        e_rev.update(cx, |this, cx| {
                                                            this.revert_patch(idx, cx);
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
                                            .bg(row_bg)
                                            .flex()
                                            .items_center()
                                            .gap(px(10.0))
                                            .font_family(theme::FONT_MONO)
                                            .text_size(px(10.0))
                                            .child(
                                                div()
                                                    .w(px(56.0))
                                                    .flex_shrink_0()
                                                    .text_color(c(t.text_muted))
                                                    .child(format!("+{}ms", l.timestamp_ms)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(44.0))
                                                    .flex_shrink_0()
                                                    .text_color(c(t.accent))
                                                    .child(l.level.clone()),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .overflow_hidden()
                                                    .text_ellipsis()
                                                    .whitespace_nowrap()
                                                    .text_color(c(t.text_secondary))
                                                    .child(l.message.clone()),
                                            )
                                            .into_any_element(),
                                    );
                                }
                                BottomTab::Console => {
                                    let Some(cl) = s.console_lines.get(idx) else {
                                        continue;
                                    };
                                    rows.push(
                                        div()
                                            .id(("con-row", idx))
                                            .h(px(20.0))
                                            .px(px(10.0))
                                            .bg(row_bg)
                                            .flex()
                                            .items_center()
                                            .font_family(theme::FONT_MONO)
                                            .text_size(px(10.5))
                                            .text_color(if cl.is_err {
                                                c(t.status_err)
                                            } else if cl.is_cmd {
                                                c(t.accent)
                                            } else {
                                                c(t.text_secondary)
                                            })
                                            .child(cl.text.clone())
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
        })
}

fn drawer_btn(
    id: &'static str,
    label: &'static str,
    accent: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    div()
        .id(id)
        .flex_shrink_0()
        .px(px(8.0))
        .py(px(2.0))
        .rounded(px(2.0))
        .bg(if accent {
            c(t.accent_dim)
        } else {
            c(t.bg_elevated)
        })
        .border_1()
        .border_color(if accent { c(t.accent) } else { c(t.border) })
        .font_family(theme::FONT_MONO)
        .text_size(px(10.0))
        .text_color(if accent {
            c(t.accent)
        } else {
            c(t.text_secondary)
        })
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}
