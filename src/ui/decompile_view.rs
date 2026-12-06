use std::cell::Cell;
use std::ops::Range;

use gpui::{
    ClipboardItem, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, StatefulInteractiveElement, Styled, Window, div, px, uniform_list,
};

use crate::ui::disasm_view::{
    PANE_HEADER_H_PX, VIEW_ROW_H_PX, format_compact_va, pane_action_btn, render_empty_pane_state,
    va_col_width,
};
use crate::ui::state::{ActiveModal, ViewMode};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::decompiler::{DecompiledFunction, DecompiledTokenKind};

thread_local! {
    static SHOW_DECOMP_VA_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
    static WARNINGS_EXPANDED: Cell<bool> = const { Cell::new(false) };
}

fn find_signature_line_idx(df: &DecompiledFunction) -> usize {
    for (idx, line) in df.lines.iter().enumerate() {
        let trimmed = line.plain.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("/*") {
            continue;
        }
        return idx;
    }
    0
}

fn select_decompile_line(
    ws: &mut VoidWorkspace,
    idx: usize,
    line_va: Option<u64>,
    cx: &mut Context<VoidWorkspace>,
) {
    ws.state.highlighted_decompile_line = Some(idx);
    ws.state.synced_vas.clear();
    if let Some(sv) = line_va {
        ws.state.synced_vas.insert(sv);
    }
    if let Some(active) = &ws.state.active_decompiled {
        for &sv in active.vas_for_line(idx) {
            ws.state.synced_vas.insert(sv);
        }
        if let Some(l) = active.lines.get(idx) {
            for &sv in &l.source_vas {
                ws.state.synced_vas.insert(sv);
            }
        }
    }
    let target_sync_va = line_va.or_else(|| {
        ws.state
            .active_decompiled
            .as_ref()
            .and_then(|a| a.vas_for_line(idx).first().copied())
    });
    if let Some(sv) = target_sync_va
        && ws.state.sync_views
    {
        ws.sync_disasm_to_va(sv, cx);
    } else {
        cx.notify();
    }
}

pub fn render_decompile_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let Some(decomp) = ws.state.active_decompiled.clone() else {
        return render_empty_pane_state(
            t,
            "decomp-empty-open",
            ws.state.analysis.is_some(),
            "Open a binary to inspect Pseudo-C",
            "Select a function in the sidebar to decompile",
            cx,
        );
    };

    let line_count = decomp.lines.len();
    let scroll = ws.state.decompile_scroll.clone();
    let entity = cx.entity().clone();
    let func_name = decomp.name.clone();
    let func_va = decomp.va;
    let cc_name = decomp.calling_convention.clone();
    let warnings = decomp.warnings.clone();
    let win_w: f32 = window.viewport_size().width.into();
    let in_split = matches!(ws.state.view_mode, ViewMode::Split);
    let compact = in_split || win_w < 1240.0;
    let sync_on = ws.state.sync_views;
    let selected_tok = ws.state.selected_token.clone();

    let default_show_va = !in_split || win_w >= 1180.0;
    let show_va = SHOW_DECOMP_VA_OVERRIDE.with(Cell::get).unwrap_or(default_show_va);
    let warnings_open = WARNINGS_EXPANDED.with(Cell::get);

    // Compute dynamic line-number width, max VA width, and longest line width for horizontal scroll
    let max_line_no = decomp
        .lines
        .last()
        .map_or(line_count, |l| l.line_no)
        .max(1);
    let digits = max_line_no.to_string().len().max(2);
    let line_no_w = ((digits as f32) * 6.4 + 12.0).max(28.0);

    let mut max_va = decomp.va;
    let mut max_line_px: f32 = 0.0;
    let indent_px = if in_split { 11.0 } else { 14.0 };
    let code_font_sz = if in_split { 10.5 } else { 11.5 };
    let char_w = code_font_sz * 0.61;

    for line in &decomp.lines {
        if let Some(sv) = line.source_va
            && sv > max_va
        {
            max_va = sv;
        }
        let has_leading_space = line
            .tokens
            .first()
            .is_some_and(|ft| !ft.text.is_empty() && ft.text.bytes().all(|b| b == b' '));
        let extra_indent = if line.indent > 0 && !has_leading_space {
            line.indent as f32 * indent_px
        } else {
            0.0
        };
        let char_len: usize = line.tokens.iter().map(|tk| tk.text.chars().count()).sum();
        let w = extra_indent + (char_len as f32) * char_w;
        if w > max_line_px {
            max_line_px = w;
        }
    }

    let va_w = if show_va {
        va_col_width(max_va, 9.5, 6.0)
    } else {
        0.0
    };
    let gutter_total_w = line_no_w + if show_va { va_w + 6.0 } else { 0.0 } + 24.0;
    let content_min_w = (gutter_total_w + max_line_px + 28.0).ceil();
    let sig_line_idx = find_signature_line_idx(&decomp);

    // No artificial max_w in Split mode — full demangled symbol expands with available space
    let func_title = div()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .text_ellipsis()
        .whitespace_nowrap()
        .font_family(theme::FONT_MONO)
        .text_size(px(10.5))
        .text_color(c(t.syn_symbol))
        .child(func_name);

    let mut header_right = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(px(2.0));

    if let Some(tok) = selected_tok {
        header_right = header_right.child(
            div()
                .id("decomp-clear-tok")
                .h(px(19.0))
                .max_w(px(110.0))
                .px(px(6.0))
                .mr(px(2.0))
                .rounded(px(4.0))
                .bg(c(t.bg_token_hl))
                .border_1()
                .border_color(ca(t.border_active, 0x99))
                .flex()
                .items_center()
                .gap(px(4.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_primary))
                .cursor_pointer()
                .hover(|st| st.bg(c(t.bg_hover)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _ev, _w, cx| {
                        this.state.selected_token = None;
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child(tok),
                )
                .child(div().flex_shrink_0().text_color(c(t.text_muted)).child("\u{00D7}")),
        );
    }

    header_right = header_right
        .child(pane_action_btn(
            t,
            "decomp-va-btn",
            "VA",
            show_va,
            true,
            cx.listener(move |_this, _ev, _w, cx| {
                SHOW_DECOMP_VA_OVERRIDE.with(|c| c.set(Some(!show_va)));
                cx.notify();
            }),
        ))
        .child(pane_action_btn(
            t,
            "decomp-sync-btn",
            "Sync",
            sync_on,
            true,
            cx.listener(|this, _ev, _w, cx| {
                this.state.sync_views = !this.state.sync_views;
                cx.notify();
            }),
        ))
        .child(pane_action_btn(
            t,
            "decomp-copy-btn",
            "Copy",
            false,
            true,
            cx.listener(|this, _ev, _w, cx| {
                if let Some(df) = &this.state.active_decompiled {
                    let plain_copy = df
                        .lines
                        .iter()
                        .map(|l| l.plain.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    cx.write_to_clipboard(ClipboardItem::new_string(plain_copy));
                    this.set_status("Copied Pseudo-C to clipboard", false, cx);
                }
            }),
        ))
        .child(pane_action_btn(
            t,
            "decomp-export-btn",
            if in_split { "Export .c" } else { "Export All" },
            false,
            true,
            cx.listener(|this, _ev, _w, cx| {
                this.export_all_c(cx);
            }),
        ));

    let mut root = div()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .w_full()
        .h_full()
        .overflow_hidden()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Standard 26px pane header matching disasm_view
        .child(
            div()
                .h(px(PANE_HEADER_H_PX))
                .w_full()
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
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
                        .overflow_hidden()
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .child(if in_split { "C" } else { "Pseudo-C" }),
                        )
                        .child(func_title)
                        .children((!compact).then(|| {
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(if cc_name.is_empty() {
                                    format!("{line_count} lines")
                                } else {
                                    format!("{cc_name} · {line_count} lines")
                                })
                        })),
                )
                .child(header_right),
        );

    if !warnings.is_empty() {
        let warn_count = warnings.len();
        let banner = if warnings_open {
            div()
                .id("decomp-warn-banner")
                .px(px(10.0))
                .py(px(4.0))
                .bg(ca(t.status_warn, 0x16))
                .border_b_1()
                .border_color(ca(t.status_warn, 0x44))
                .flex()
                .flex_col()
                .gap(px(2.0))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|_this, _ev, _w, cx| {
                        WARNINGS_EXPANDED.with(|c| c.set(false));
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(9.5))
                        .text_color(c(t.status_warn))
                        .child(format!("Decompiler notes ({warn_count})"))
                        .child("Hide"),
                )
                .children(warnings.iter().map(|w| {
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.status_warn))
                        .child(format!("// {w}"))
                }))
        } else {
            div()
                .id("decomp-warn-banner")
                .px(px(10.0))
                .py(px(3.0))
                .bg(ca(t.status_warn, 0x16))
                .border_b_1()
                .border_color(ca(t.status_warn, 0x44))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .cursor_pointer()
                .hover(|st| st.bg(ca(t.status_warn, 0x22)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|_this, _ev, _w, cx| {
                        WARNINGS_EXPANDED.with(|c| c.set(true));
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.status_warn))
                        .child(format!("// note: {}", warnings.join(" | "))),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .font_family(theme::FONT_UI)
                        .text_size(px(9.5))
                        .text_color(ca(t.status_warn, 0xCC))
                        .child(if warn_count > 1 {
                            format!("{warn_count} notes")
                        } else {
                            "Expand".to_string()
                        }),
                )
        };
        root = root.child(banner);
    }

    // Horizontal-scrollable wrapper around virtualized vertical uniform_list so long C lines never clip silently
    root.child(
        div()
            .id("decomp-hscroll")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .w_full()
            .overflow_x_scroll()
            .child(
                div()
                    .min_w_full()
                    .w(px(content_min_w))
                    .h_full()
                    .child(
                        uniform_list(
                            "decomp-list",
                            line_count,
                            move |range: Range<usize>, _w, cx| {
                                let mut rows = Vec::with_capacity(range.len());
                                let ws_ref = entity.read(cx);
                                let Some(df) = &ws_ref.state.active_decompiled else {
                                    return rows;
                                };
                                let pal = theme::p();
                                let highlighted = ws_ref.state.highlighted_decompile_line;
                                let cur_va = ws_ref.state.current_va;
                                let sync_views = ws_ref.state.sync_views;
                                let synced_vas = &ws_ref.state.synced_vas;
                                let selected_tok = ws_ref.state.selected_token.as_deref();

                                let synced_lines_for_cur = df.lines_for_va(cur_va);
                                for idx in range {
                                    let Some(line) = df.lines.get(idx) else {
                                        continue;
                                    };
                                    let is_direct_hl = highlighted == Some(idx);
                                    let is_va_sync = sync_views
                                        && (synced_lines_for_cur.contains(&idx)
                                            || line.source_vas.iter().any(|sv| {
                                                *sv == cur_va || synced_vas.contains(sv)
                                            })
                                            || line.source_va.is_some_and(|sv| {
                                                sv == cur_va || synced_vas.contains(&sv)
                                            }));
                                    let bg = if is_direct_hl {
                                        c(pal.bg_selected)
                                    } else if is_va_sync {
                                        c(pal.bg_sync)
                                    } else if idx % 2 == 1 {
                                        c(pal.bg_row_alt)
                                    } else {
                                        c(pal.bg_base)
                                    };

                                    let line_va = line
                                        .source_va
                                        .or_else(|| line.source_vas.first().copied());
                                    let line_no = line.line_no;
                                    let line_plain = line.plain.clone();
                                    let entity_line = entity.clone();
                                    let entity_copy = entity.clone();

                                    let mut row = div()
                                        .id(("dec-line", idx))
                                        .h(px(VIEW_ROW_H_PX))
                                        .w_full()
                                        .pr(px(12.0))
                                        .flex()
                                        .items_center()
                                        .bg(bg)
                                        .border_l_2()
                                        .border_color(if is_direct_hl {
                                            c(pal.accent)
                                        } else if is_va_sync {
                                            ca(pal.accent, 0x99)
                                        } else {
                                            ca(pal.border, 0)
                                        })
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(code_font_sz))
                                        .cursor_pointer()
                                        .hover(|st| st.bg(c(pal.bg_hover)))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            entity_line.update(cx, |this, cx| {
                                                select_decompile_line(this, idx, line_va, cx);
                                            });
                                        })
                                        .on_mouse_down(MouseButton::Right, move |_ev, _w, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                line_plain.clone(),
                                            ));
                                            entity_copy.update(cx, |this, cx| {
                                                select_decompile_line(this, idx, line_va, cx);
                                                this.set_status(
                                                    format!("Copied line {line_no} to clipboard"),
                                                    false,
                                                    cx,
                                                );
                                            });
                                        });

                                    // Right-aligned dynamic line-number gutter + optional VA + hairline divider
                                    let mut gutter = div()
                                        .h_full()
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .pl(px(4.0))
                                        .pr(px(6.0))
                                        .mr(px(8.0))
                                        .border_r_1()
                                        .border_color(c(pal.border_subtle))
                                        .child(
                                            div()
                                                .w(px(line_no_w))
                                                .flex_shrink_0()
                                                .pr(px(if show_va { 6.0 } else { 2.0 }))
                                                .flex()
                                                .justify_end()
                                                .whitespace_nowrap()
                                                .text_size(px(9.5))
                                                .text_color(if is_direct_hl {
                                                    c(pal.text_secondary)
                                                } else {
                                                    c(pal.text_muted)
                                                })
                                                .child(format!("{line_no}")),
                                        );

                                    if show_va {
                                        gutter = gutter.child(
                                            div()
                                                .w(px(va_w))
                                                .flex_shrink_0()
                                                .overflow_hidden()
                                                .text_ellipsis()
                                                .whitespace_nowrap()
                                                .text_size(px(9.5))
                                                .text_color(c(pal.syn_address))
                                                .child(
                                                    line.source_va
                                                        .map(format_compact_va)
                                                        .unwrap_or_default(),
                                                ),
                                        );
                                    }

                                    row = row.child(gutter);

                                    // Insert spacer only when emit.rs did not emit leading whitespace
                                    let has_leading_space_tok =
                                        line.tokens.first().is_some_and(|ft| {
                                            !ft.text.is_empty()
                                                && ft.text.chars().all(|ch| ch == ' ')
                                        });
                                    if line.indent > 0 && !has_leading_space_tok {
                                        row = row.child(
                                            div()
                                                .w(px(line.indent as f32 * indent_px))
                                                .flex_shrink_0(),
                                        );
                                    }

                                    let mut tok_row = div()
                                        .flex_1()
                                        .flex()
                                        .items_center()
                                        .whitespace_nowrap();

                                    for (t_idx, tok) in line.tokens.iter().enumerate() {
                                        let col = match tok.kind {
                                            DecompiledTokenKind::Keyword => pal.syn_keyword,
                                            DecompiledTokenKind::Type => pal.syn_type,
                                            DecompiledTokenKind::FunctionName
                                            | DecompiledTokenKind::SymbolRef => pal.syn_symbol,
                                            DecompiledTokenKind::Variable => pal.text_primary,
                                            DecompiledTokenKind::Number => pal.syn_immediate,
                                            DecompiledTokenKind::StringLit => pal.syn_string,
                                            DecompiledTokenKind::Operator => pal.syn_operator,
                                            DecompiledTokenKind::Punctuation => pal.syn_punct,
                                            DecompiledTokenKind::Comment => pal.syn_comment,
                                            DecompiledTokenKind::Label => pal.syn_label,
                                        };

                                        let is_ident = matches!(
                                            tok.kind,
                                            DecompiledTokenKind::Variable
                                                | DecompiledTokenKind::FunctionName
                                                | DecompiledTokenKind::SymbolRef
                                                | DecompiledTokenKind::Type
                                                | DecompiledTokenKind::Label
                                        ) && !tok.text.trim().is_empty();

                                        let tok_key = tok
                                            .var_name
                                            .as_deref()
                                            .or(tok.field_name.as_deref())
                                            .or(tok.type_name.as_deref())
                                            .unwrap_or(tok.text.trim());
                                        let is_tok_hl = is_ident
                                            && selected_tok.is_some_and(|st| st == tok_key);
                                        let tok_id = (idx << 10) | (t_idx & 0x3FF);

                                        if let Some(target_va) = tok.target_va {
                                            let entity_tok = entity.clone();
                                            let tok_text = tok_key.to_string();
                                            let is_self_hdr = target_va == func_va
                                                && matches!(
                                                    tok.kind,
                                                    DecompiledTokenKind::FunctionName
                                                )
                                                && idx <= sig_line_idx;
                                            let mut el = div()
                                                .id(("dec-tok", tok_id))
                                                .text_color(c(col))
                                                .rounded(px(2.0))
                                                .cursor_pointer()
                                                .hover(|st| st.bg(ca(pal.accent, 0x24)));
                                            if is_tok_hl {
                                                el = el.bg(c(pal.bg_token_hl));
                                            }
                                            tok_row = tok_row.child(
                                                el.on_mouse_down(
                                                    MouseButton::Left,
                                                    move |ev, window, cx| {
                                                        cx.stop_propagation();
                                                        let txt = tok_text.clone();
                                                        entity_tok.update(cx, |this, cx| {
                                                            if is_self_hdr && ev.click_count >= 2 {
                                                                this.open_modal(
                                                                    ActiveModal::Rename(func_va),
                                                                    window,
                                                                    cx,
                                                                );
                                                            } else if is_self_hdr
                                                                || ev.modifiers.shift
                                                            {
                                                                toggle_tok(this, txt);
                                                                select_decompile_line(
                                                                    this, idx, line_va, cx,
                                                                );
                                                            } else {
                                                                this.jump_to_va(
                                                                    target_va, true, cx,
                                                                );
                                                            }
                                                        });
                                                    },
                                                )
                                                .child(tok.text.clone()),
                                            );
                                        } else if is_ident {
                                            let entity_tok = entity.clone();
                                            let tok_text = tok_key.to_string();
                                            let mut el = div()
                                                .id(("dec-tok", tok_id))
                                                .text_color(c(col))
                                                .rounded(px(2.0))
                                                .cursor_pointer()
                                                .hover(|st| st.bg(ca(pal.accent, 0x18)));
                                            if is_tok_hl {
                                                el = el.bg(c(pal.bg_token_hl));
                                            }
                                            tok_row = tok_row.child(
                                                el.on_mouse_down(
                                                    MouseButton::Left,
                                                    move |_ev, _w, cx| {
                                                        cx.stop_propagation();
                                                        let txt = tok_text.clone();
                                                        entity_tok.update(cx, |this, cx| {
                                                            toggle_tok(this, txt);
                                                            select_decompile_line(
                                                                this, idx, line_va, cx,
                                                            );
                                                        });
                                                    },
                                                )
                                                .child(tok.text.clone()),
                                            );
                                        } else {
                                            tok_row = tok_row.child(
                                                div().text_color(c(col)).child(tok.text.clone()),
                                            );
                                        }
                                    }

                                    row = row.child(tok_row);
                                    rows.push(row.into_any_element());
                                }
                                rows
                            },
                        )
                        .track_scroll(scroll)
                        .size_full(),
                    ),
            ),
    )
    .into_any_element()
}

fn toggle_tok(ws: &mut VoidWorkspace, txt: String) {
    if ws.state.selected_token.as_deref() == Some(txt.as_str()) {
        ws.state.selected_token = None;
    } else {
        ws.state.selected_token = Some(txt);
    }
}
