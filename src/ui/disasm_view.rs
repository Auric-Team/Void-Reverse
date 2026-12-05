use std::ops::Range;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled, Window, div, px,
    uniform_list,
};

use void_reverse::core::types::{InsnKind, Instruction};
use crate::ui::state::{DisasmRow, ViewMode};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_disasm_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let row_count = ws.state.disasm_rows.len();
    if row_count == 0 {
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
                "Select a function to disassemble"
            } else {
                "Open a binary to begin disassembly"
            })
            .into_any_element();
    }

    let scroll = ws.state.disasm_scroll.clone();
    let entity = cx.entity().clone();
    let compact = window.viewport_size().width < px(1240.0);
    let hide_bytes_compact = compact && matches!(ws.state.view_mode, ViewMode::Split);
    let show_bytes = ws.state.show_bytes_in_disasm && !hide_bytes_compact;
    let func_name = ws
        .state
        .selected_func_va
        .and_then(|va| ws.state.resolve_name_at_va(va))
        .unwrap_or_else(|| "Disassembly".to_string());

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
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_MUTED))
                                .child("DISASM"),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(theme::ACCENT))
                                .child(func_name),
                        ),
                )
                .child(
                    div()
                        .id("disasm-toggle-bytes")
                        .px(px(6.0))
                        .py(px(1.0))
                        .rounded(px(2.0))
                        .border_1()
                        .border_color(c(theme::BORDER))
                        .bg(if show_bytes {
                            c(theme::ACCENT_DIM)
                        } else {
                            c(theme::BG_PANEL)
                        })
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(if show_bytes {
                            c(theme::ACCENT)
                        } else {
                            c(theme::TEXT_SECONDARY)
                        })
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.show_bytes_in_disasm = !this.state.show_bytes_in_disasm;
                                cx.notify();
                            }),
                        )
                        .child(if show_bytes { "Bytes: ON" } else { "Bytes: OFF" }),
                ),
        )
        // Virtualized instruction list
        .child(
            uniform_list("disasm-list", row_count, move |range: Range<usize>, _w, cx| {
                let mut items = Vec::with_capacity(range.len());
                let ws_ref = entity.read(cx);
                let s = &ws_ref.state;
                for idx in range {
                    if let Some(row) = s.disasm_rows.get(idx) {
                        items.push(render_disasm_row(s, idx, row, show_bytes, &entity));
                    }
                }
                items
            })
            .track_scroll(scroll)
            .flex_1()
            .w_full(),
        )
        .into_any_element()
}

fn render_disasm_row(
    s: &crate::ui::state::WorkspaceState,
    idx: usize,
    row: &DisasmRow,
    show_bytes: bool,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::AnyElement {
    match row {
        DisasmRow::FuncHeader {
            va,
            name,
            size,
            xref_count,
        } => div()
            .id(("dis-hdr", idx))
            .h(px(24.0))
            .w_full()
            .px(px(10.0))
            .bg(c(theme::BG_PANEL))
            .border_b_1()
            .border_color(c(theme::BORDER))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .font_family(theme::FONT_MONO)
            .text_size(px(11.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .min_w_0()
                    .flex_1()
                    .overflow_x_hidden()
                    .whitespace_nowrap()
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(c(theme::SYN_ADDRESS))
                            .child(format!("{va:08x}")),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .overflow_x_hidden()
                            .whitespace_nowrap()
                            .text_color(c(theme::SYN_SYMBOL))
                            .child(format!("proc {name}")),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .text_size(px(10.0))
                    .text_color(c(theme::TEXT_MUTED))
                    .child(format!("size=0x{size:x}  xrefs={xref_count}")),
            )
            .into_any_element(),

        DisasmRow::Insn {
            va,
            insn,
            is_target,
        } => {
            let va = *va;
            let selected = s.current_va == va;
            let bg = if selected {
                c(theme::BG_SELECTED)
            } else if idx % 2 == 1 {
                c(theme::BG_ROW_ALT)
            } else {
                c(theme::BG_BASE)
            };

            let mnem_col = match insn.kind {
                InsnKind::Call | InsnKind::Branch | InsnKind::CondBranch | InsnKind::Return => {
                    theme::SYN_CTRL
                }
                InsnKind::DataTransfer => theme::SYN_LOAD_STORE,
                InsnKind::Arithmetic => theme::SYN_ARITH,
                InsnKind::System => theme::STATUS_WARN,
                InsnKind::Nop => theme::TEXT_MUTED,
                InsnKind::Normal | InsnKind::Invalid => theme::TEXT_PRIMARY,
            };

            let user_comment = s.annotations.comments.get(&va).cloned();
            let auto_comment = user_comment.or_else(|| insn.comment.clone());
            let target_va = insn.branch_target;
            let target_label = target_va.and_then(|tv| s.resolve_name_at_va(tv));
            let entity_row = entity.clone();
            let entity_jump = entity.clone();

            let mut row_div = div()
                .id(("dis-row", idx))
                .h(px(21.0))
                .w_full()
                .px(px(10.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .bg(bg)
                .border_l_2()
                .border_color(if selected {
                    c(theme::ACCENT)
                } else {
                    ca(theme::BORDER, 0)
                })
                .font_family(theme::FONT_MONO)
                .text_size(px(11.5))
                .cursor_pointer()
                .hover(|st| st.bg(c(theme::BG_HOVER)))
                .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                    entity_row.update(cx, |this, cx| {
                        this.select_disasm_va(va, cx);
                    });
                })
                // Address gutter
                .child(
                    div()
                        .w(px(88.0))
                        .flex_shrink_0()
                        .text_color(if *is_target {
                            c(theme::SYN_LABEL)
                        } else {
                            c(theme::SYN_ADDRESS)
                        })
                        .child(format!("{va:08x}")),
                );

            // Optional raw bytes
            if show_bytes {
                let bytes_str = insn
                    .bytes
                    .iter()
                    .take(4)
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                row_div = row_div.child(
                    div()
                        .w(px(92.0))
                        .flex_shrink_0()
                        .text_size(px(10.5))
                        .text_color(c(theme::TEXT_MUTED))
                        .child(bytes_str),
                );
            }

            // Mnemonic
            row_div = row_div.child(
                div()
                    .w(px(62.0))
                    .flex_shrink_0()
                    .text_color(c(mnem_col))
                    .child(insn.mnemonic.clone()),
            );

            // Operands (with semantic coloring)
            row_div = row_div.child(render_operands_tokens(insn));

            // Clickable jump target badge
            if let Some(tv) = target_va {
                let lbl = target_label.unwrap_or_else(|| format!("0x{tv:x}"));
                row_div = row_div.child(
                    div()
                        .id(("dis-tgt", idx))
                        .px(px(5.0))
                        .rounded(px(2.0))
                        .bg(ca(theme::SYN_SYMBOL, 0x1E))
                        .text_size(px(10.5))
                        .text_color(c(theme::SYN_SYMBOL))
                        .cursor_pointer()
                        .hover(|st| st.bg(ca(theme::SYN_SYMBOL, 0x38)))
                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                            cx.stop_propagation();
                            entity_jump.update(cx, |this, cx| {
                                this.jump_to_va(tv, true, cx);
                            });
                        })
                        .child(format!("-> {lbl}")),
                );
            }

            // Comment
            if let Some(cmt) = auto_comment {
                row_div = row_div.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_x_hidden()
                        .whitespace_nowrap()
                        .text_color(c(theme::SYN_COMMENT))
                        .child(format!("; {cmt}")),
                );
            }

            row_div.into_any_element()
        }
    }
}

fn render_operands_tokens(insn: &Instruction) -> gpui::Div {
    let mut container = div().flex().items_center().max_w(px(230.0)).overflow_x_hidden().whitespace_nowrap();
    if insn.operands.is_empty() {
        return container;
    }

    // Fast lightweight semantic tokenizer for registers / immediates / punctuation
    let ops = &insn.operands;
    let mut i = 0;
    let bytes = ops.as_bytes();
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '#' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c2 = bytes[i] as char;
                if c2.is_ascii_alphanumeric() || c2 == '_' {
                    i += 1;
                } else {
                    break;
                }
            }
            let tok = &ops[start..i];
            let col = classify_operand_token(tok);
            container = container.child(div().text_color(c(col)).child(tok.to_string()));
        } else {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c2 = bytes[i] as char;
                if c2.is_ascii_alphanumeric() || c2 == '_' || c2 == '#' {
                    break;
                }
                i += 1;
            }
            let sep = &ops[start..i];
            container = container.child(
                div()
                    .text_color(c(theme::TEXT_SECONDARY))
                    .child(sep.to_string()),
            );
        }
    }
    container
}

fn classify_operand_token(tok: &str) -> u32 {
    if tok.starts_with('#') || tok.starts_with("0x") || tok.chars().all(|c| c.is_ascii_digit()) {
        return theme::SYN_IMMEDIATE;
    }
    let lower = tok.to_ascii_lowercase();
    if is_register_name(&lower) {
        return theme::SYN_REGISTER;
    }
    theme::TEXT_PRIMARY
}

fn is_register_name(s: &str) -> bool {
    if matches!(
        s,
        "sp" | "wsp"
            | "lr"
            | "pc"
            | "fp"
            | "xzr"
            | "wzr"
            | "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "rip"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "ebp"
            | "esp"
            | "eip"
    ) {
        return true;
    }
    if let Some(rest) = s
        .strip_prefix('x')
        .or_else(|| s.strip_prefix('w'))
        .or_else(|| s.strip_prefix('v'))
        .or_else(|| s.strip_prefix('d'))
        .or_else(|| s.strip_prefix('s'))
        .or_else(|| s.strip_prefix('q'))
        .or_else(|| s.strip_prefix('r'))
        && !rest.is_empty()
        && rest.len() <= 3
        && rest
            .trim_end_matches(['d', 'w', 'b'])
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}
