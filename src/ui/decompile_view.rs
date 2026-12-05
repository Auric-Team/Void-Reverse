use std::ops::Range;

use gpui::{
    ClipboardItem, Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled,
    Window, div, px, uniform_list,
};

use void_reverse::decompiler::DecompiledTokenKind;
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_decompile_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let Some(decomp) = ws.state.active_decompiled.clone() else {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(theme::BG_BASE))
            .text_size(px(12.0))
            .text_color(c(theme::TEXT_MUTED))
            .child(if ws.state.analysis.is_some() {
                "Select a function to decompile"
            } else {
                "Open a binary to inspect Hex-Rays Pseudo-C"
            })
            .into_any_element();
    };

    let line_count = decomp.lines.len();
    let scroll = ws.state.decompile_scroll.clone();
    let entity = cx.entity().clone();
    let func_name = decomp.name.clone();
    let compact = window.viewport_size().width < px(1240.0);
    let is_64_va = decomp.va > 0xFFFF_FFFF;
    let line_no_w = if compact { 32.0 } else { 40.0 };
    let va_w = if compact {
        66.0
    } else if is_64_va {
        98.0
    } else {
        72.0
    };
    let plain_copy = decomp
        .lines
        .iter()
        .map(|l| l.plain.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    div()
        .flex_1()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(theme::BG_BASE))
        // Pane header
        .child(
            div()
                .h(px(26.0))
                .px(px(10.0))
                .bg(c(theme::BG_SURFACE))
                .border_b_1()
                .border_color(c(theme::BORDER))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .min_w_0()
                        .flex_1()
                        .overflow_hidden()
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_MUTED))
                                .child("PSEUDO-C"),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .overflow_x_hidden()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(theme::SYN_SYMBOL))
                                .child(func_name),
                        )
                        .children((!compact).then(|| {
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(theme::TEXT_MUTED))
                                .child(format!("{line_count} lines"))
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
                                .id("decomp-copy-btn")
                                .flex_shrink_0()
                                .px(px(6.0))
                                .py(px(1.0))
                                .rounded(px(2.0))
                                .bg(c(theme::BG_PANEL))
                                .border_1()
                                .border_color(c(theme::BORDER))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(theme::TEXT_SECONDARY))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(theme::BG_HOVER)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            plain_copy.clone(),
                                        ));
                                        this.set_status("Copied function C to clipboard", false, cx);
                                    }),
                                )
                                .child("Copy C"),
                        )
                        .child(
                            div()
                                .id("decomp-export-btn")
                                .flex_shrink_0()
                                .px(px(6.0))
                                .py(px(1.0))
                                .rounded(px(2.0))
                                .bg(c(theme::ACCENT_DIM))
                                .border_1()
                                .border_color(c(theme::ACCENT))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(theme::ACCENT))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(theme::BG_HOVER)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.export_all_c(cx);
                                    }),
                                )
                                .child("Export .c"),
                        ),
                ),
        )
        // Virtualized Pseudo-C lines
        .child(
            uniform_list("decomp-list", line_count, move |range: Range<usize>, _w, cx| {
                let mut rows = Vec::with_capacity(range.len());
                let ws_ref = entity.read(cx);
                let Some(df) = &ws_ref.state.active_decompiled else {
                    return rows;
                };
                let highlighted = ws_ref.state.highlighted_decompile_line;
                let cur_va = ws_ref.state.current_va;

                for idx in range {
                    let Some(line) = df.lines.get(idx) else {
                        continue;
                    };
                    let is_hl = highlighted == Some(idx)
                        || line.source_va.is_some_and(|sv| sv == cur_va);
                    let bg = if is_hl {
                        c(theme::BG_SELECTED)
                    } else if idx % 2 == 1 {
                        c(theme::BG_ROW_ALT)
                    } else {
                        c(theme::BG_BASE)
                    };

                    let line_va = line.source_va;
                    let entity_line = entity.clone();

                    let mut row = div()
                        .id(("dec-line", idx))
                        .h(px(20.0))
                        .w_full()
                        .px(px(10.0))
                        .flex()
                        .items_center()
                        .bg(bg)
                        .border_l_2()
                        .border_color(if is_hl {
                            c(theme::ACCENT)
                        } else {
                            ca(theme::BORDER, 0)
                        })
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .hover(|st| st.bg(c(theme::BG_HOVER)))
                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                            entity_line.update(cx, |this, cx| {
                                this.state.highlighted_decompile_line = Some(idx);
                                if let Some(sv) = line_va {
                                    this.sync_disasm_to_va(sv, cx);
                                }
                                cx.notify();
                            });
                        })
                        // Line number gutter
                        .child(
                            div()
                                .w(px(line_no_w))
                                .flex_shrink_0()
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_MUTED))
                                .child(format!("{}", line.line_no)),
                        )
                        // VA gutter
                        .child(
                            div()
                                .w(px(va_w))
                                .flex_shrink_0()
                                .mr(px(6.0))
                                .text_size(px(10.0))
                                .text_color(c(theme::SYN_ADDRESS))
                                .child(
                                    line.source_va
                                        .map(|v| format!("{v:08x}"))
                                        .unwrap_or_default(),
                                ),
                        );

                    // Indent spacer
                    if line.indent > 0 {
                        row = row.child(div().w(px(line.indent as f32 * 14.0)));
                    }

                    // Tokens
                    let mut tok_row = div().flex().items_center().whitespace_nowrap();
                    for (t_idx, tok) in line.tokens.iter().enumerate() {
                        let col = match tok.kind {
                            DecompiledTokenKind::Keyword => theme::SYN_KEYWORD,
                            DecompiledTokenKind::Type => theme::SYN_TYPE,
                            DecompiledTokenKind::FunctionName | DecompiledTokenKind::SymbolRef => {
                                theme::SYN_SYMBOL
                            }
                            DecompiledTokenKind::Variable => theme::TEXT_PRIMARY,
                            DecompiledTokenKind::Number => theme::SYN_IMMEDIATE,
                            DecompiledTokenKind::StringLit => theme::SYN_STRING,
                            DecompiledTokenKind::Operator => theme::SYN_OPERATOR,
                            DecompiledTokenKind::Punctuation => theme::SYN_PUNCT,
                            DecompiledTokenKind::Comment => theme::SYN_COMMENT,
                            DecompiledTokenKind::Label => theme::SYN_LABEL,
                        };

                        if let Some(target_va) = tok.target_va {
                            let entity_tok = entity.clone();
                            tok_row = tok_row.child(
                                div()
                                    .id(("dec-tok", idx * 64 + t_idx))
                                    .text_color(c(col))
                                    .cursor_pointer()
                                    .hover(|st| st.bg(ca(theme::ACCENT, 0x26)))
                                    .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                        cx.stop_propagation();
                                        entity_tok.update(cx, |this, cx| {
                                            this.jump_to_va(target_va, true, cx);
                                        });
                                    })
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
            })
            .track_scroll(scroll)
            .flex_1()
            .w_full(),
        )
        .into_any_element()
}
