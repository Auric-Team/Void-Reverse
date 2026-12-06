use std::ops::Range;

use gpui::{
    ClipboardItem, Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled,
    Window, div, px, uniform_list,
};

use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::decompiler::DecompiledTokenKind;

pub fn render_decompile_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let Some(decomp) = ws.state.active_decompiled.clone() else {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(t.bg_base))
            .font_family(theme::FONT_MONO)
            .text_size(px(11.5))
            .text_color(c(t.text_muted))
            .child(if ws.state.analysis.is_some() {
                "Select a function to decompile"
            } else {
                "Open a binary to inspect Pseudo-C"
            })
            .into_any_element();
    };

    let line_count = decomp.lines.len();
    let scroll = ws.state.decompile_scroll.clone();
    let entity = cx.entity().clone();
    let func_name = decomp.name.clone();
    let func_va = decomp.va;
    let cc_name = decomp.calling_convention.clone();
    let warnings = decomp.warnings.clone();
    let in_split = matches!(ws.state.view_mode, crate::ui::state::ViewMode::Split);
    let compact = in_split || window.viewport_size().width < px(1240.0);
    let is_64_va = decomp.va > 0xFFFF_FFFF;
    let sync_on = ws.state.sync_views;
    let line_no_w = if in_split { 24.0 } else { 34.0 };
    let va_w = if is_64_va {
        if in_split { 72.0 } else { 86.0 }
    } else if in_split {
        56.0
    } else {
        66.0
    };
    let indent_px = if in_split { 11.0 } else { 14.0 };
    let code_font_sz = if in_split { 11.0 } else { 11.5 };

    let mut func_title = div()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .text_ellipsis()
        .whitespace_nowrap()
        .font_family(theme::FONT_MONO)
        .text_size(px(10.5))
        .text_color(c(t.syn_symbol));
    if in_split {
        func_title = func_title.max_w(px(145.0));
    }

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
        // Sleek 24px pane header (zero neon bloat, never clips right buttons)
        .child(
            div()
                .h(px(24.0))
                .w_full()
                .px(px(6.0))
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
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(if in_split { "C" } else { "PSEUDO-C" }),
                        )
                        .child(func_title.child(func_name))
                        .children((!compact).then(|| {
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(if cc_name.is_empty() {
                                    format!("{line_count}L")
                                } else {
                                    format!("{cc_name} · {line_count}L")
                                })
                        })),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(3.0))
                        .child(hdr_btn(
                            t,
                            "decomp-sync-btn",
                            "Sync",
                            sync_on,
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.sync_views = !this.state.sync_views;
                                cx.notify();
                            }),
                        ))
                        .child(hdr_btn(
                            t,
                            "decomp-copy-btn",
                            "Copy",
                            false,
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
                        .child(hdr_btn(
                            t,
                            "decomp-export-btn",
                            "Export",
                            false,
                            cx.listener(|this, _ev, _w, cx| {
                                this.export_all_c(cx);
                            }),
                        )),
                ),
        );

    if !warnings.is_empty() {
        root = root.child(
            div()
                .px(px(10.0))
                .py(px(3.0))
                .bg(ca(t.status_warn, 0x16))
                .border_b_1()
                .border_color(ca(t.status_warn, 0x44))
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .text_color(c(t.status_warn))
                .overflow_x_hidden()
                .whitespace_nowrap()
                .child(format!("// note: {}", warnings.join(" | "))),
        );
    }

    root.child(
        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_hidden()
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
                                    || line
                                        .source_va
                                        .is_some_and(|sv| sv == cur_va || synced_vas.contains(&sv)));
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
                            let entity_line = entity.clone();

                            let mut row = div()
                                .id(("dec-line", idx))
                                .h(px(20.0))
                                .w_full()
                                .px(px(6.0))
                                .flex()
                                .items_center()
                                .overflow_hidden()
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
                                        this.state.highlighted_decompile_line = Some(idx);
                                        this.state.synced_vas.clear();
                                        if let Some(sv) = line_va {
                                            this.state.synced_vas.insert(sv);
                                        }
                                        if let Some(active) = &this.state.active_decompiled {
                                            for &sv in active.vas_for_line(idx) {
                                                this.state.synced_vas.insert(sv);
                                            }
                                            if let Some(l) = active.lines.get(idx) {
                                                for &sv in &l.source_vas {
                                                    this.state.synced_vas.insert(sv);
                                                }
                                            }
                                        }
                                        let target_sync_va = line_va.or_else(|| {
                                            this.state
                                                .active_decompiled
                                                .as_ref()
                                                .and_then(|a| a.vas_for_line(idx).first().copied())
                                        });
                                        if let Some(sv) = target_sync_va
                                            && this.state.sync_views
                                        {
                                            this.sync_disasm_to_va(sv, cx);
                                        } else {
                                            cx.notify();
                                        }
                                    });
                                })
                                // Line number gutter
                                .child(
                                    div()
                                        .w(px(line_no_w))
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_size(px(9.5))
                                        .text_color(c(pal.text_muted))
                                        .child(format!("{line_no}")),
                                )
                                // VA gutter (strict single-line nowrap, strips redundant leading zeros above 8 hex digits)
                                .child(
                                    div()
                                        .w(px(va_w))
                                        .flex_shrink_0()
                                        .mr(px(4.0))
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_size(px(9.5))
                                        .text_color(c(pal.syn_address))
                                        .child(
                                            line.source_va
                                                .map(|v| {
                                                    if v > 0xFFFF_FFFF {
                                                        format!("{v:x}")
                                                    } else {
                                                        format!("{v:08x}")
                                                    }
                                                })
                                                .unwrap_or_default(),
                                        ),
                                );

                            // Fix double-indentation: only insert spacer if emit.rs did NOT
                            // already emit a leading whitespace token.
                            let has_leading_space_tok = line.tokens.first().is_some_and(|ft| {
                                !ft.text.is_empty() && ft.text.chars().all(|ch| ch == ' ')
                            });
                            if line.indent > 0 && !has_leading_space_tok {
                                row = row.child(
                                    div()
                                        .w(px(line.indent as f32 * indent_px))
                                        .flex_shrink_0(),
                                );
                            }

                            // Syntax-highlighted interactive tokens
                            let mut tok_row = div()
                                .flex_1()
                                .min_w_0()
                                .overflow_x_hidden()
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
                                    let is_self_hdr = target_va == func_va && idx == 0;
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
                                            move |ev, _w, cx| {
                                                cx.stop_propagation();
                                                let txt = tok_text.clone();
                                                entity_tok.update(cx, |this, cx| {
                                                    if is_self_hdr || ev.modifiers.shift {
                                                        toggle_tok(this, txt);
                                                        cx.notify();
                                                    } else {
                                                        this.jump_to_va(target_va, true, cx);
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
                                                    this.state.highlighted_decompile_line =
                                                        Some(idx);
                                                    toggle_tok(this, txt);
                                                    if let Some(sv) = line_va
                                                        && this.state.sync_views
                                                    {
                                                        this.sync_disasm_to_va(sv, cx);
                                                    } else {
                                                        cx.notify();
                                                    }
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

fn hdr_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .flex_shrink_0()
        .px(px(5.0))
        .py(px(1.0))
        .rounded(px(2.0))
        .bg(if active {
            c(t.accent_dim)
        } else {
            c(t.bg_panel)
        })
        .border_1()
        .border_color(if active { c(t.border_active) } else { c(t.border) })
        .font_family(theme::FONT_MONO)
        .text_size(px(9.5))
        .text_color(if active {
            c(t.text_primary)
        } else {
            c(t.text_secondary)
        })
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}
