use std::ops::Range;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled, Window, div, px,
    uniform_list,
};

use crate::ui::state::ActiveModal;
use crate::ui::theme::{self, c};
use crate::ui::workspace::VoidWorkspace;

pub fn render_hex_view(
    ws: &mut VoidWorkspace,
    _window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let Some(analysis) = &ws.state.analysis else {
        return div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .text_color(c(theme::TEXT_MUTED))
            .child("Load a binary to inspect hex bytes")
            .into_any_element();
    };

    let data = &analysis.image.data;
    if data.is_empty() {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(theme::BG_BASE))
            .text_size(px(12.0))
            .text_color(c(theme::TEXT_MUTED))
            .child("Binary contains 0 bytes")
            .into_any_element();
    }
    let total_rows = data.len().div_ceil(16);
    let sel_off = ws
        .state
        .hex_selected_offset
        .or_else(|| analysis.image.va_to_offset(ws.state.current_va))
        .unwrap_or(0)
        .min(data.len().saturating_sub(1));

    let sel_va = analysis
        .image
        .offset_to_va(sel_off)
        .unwrap_or(sel_off as u64);
    let sec_name = analysis
        .image
        .section_at_offset(sel_off)
        .map(|s| s.name.clone())
        .unwrap_or_else(|| "<unmapped>".to_string());

    let mut eff = [0u8; 8];
    let avail = (data.len() - sel_off).min(8);
    eff[..avail].copy_from_slice(&data[sel_off..sel_off + avail]);
    for i in 0..avail {
        let b_va = sel_va + i as u64;
        for p in &ws.state.annotations.patches {
            if b_va >= p.va && (b_va - p.va) < p.patched.len() as u64 {
                eff[i] = p.patched[(b_va - p.va) as usize];
            }
        }
    }

    let u8_val = eff[0];
    let u16_val = if avail >= 2 {
        u16::from_le_bytes([eff[0], eff[1]])
    } else {
        0
    };
    let u32_val = if avail >= 4 {
        u32::from_le_bytes([eff[0], eff[1], eff[2], eff[3]])
    } else {
        0
    };
    let u64_val = if avail >= 8 {
        u64::from_le_bytes(eff)
    } else {
        0
    };

    let scroll = ws.state.hex_scroll.clone();
    let entity = cx.entity().clone();

    div()
        .flex_1()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(theme::BG_BASE))
        // Hex toolbar / data inspector strip
        .child(
            div()
                .h(px(30.0))
                .px(px(12.0))
                .bg(c(theme::BG_SURFACE))
                .border_b_1()
                .border_color(c(theme::BORDER))
                .flex()
                .items_center()
                .justify_between()
                .font_family(theme::FONT_MONO)
                .text_size(px(11.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(12.0))
                        .child(
                            div()
                                .text_color(c(theme::ACCENT))
                                .child(format!("OFF 0x{sel_off:08X}")),
                        )
                        .child(
                            div()
                                .text_color(c(theme::TEXT_SECONDARY))
                                .child(format!("VA 0x{sel_va:08X}")),
                        )
                        .child(
                            div()
                                .text_color(c(theme::SYN_IMMEDIATE))
                                .child(sec_name),
                        )
                        .child(
                            div()
                                .text_color(c(theme::TEXT_MUTED))
                                .child(format!(
                                    "u8:{u8_val:02X}  u16:{u16_val:04X}  u32:{u32_val:08X}  u64:{u64_val:016X}"
                                )),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("hex-patch-btn")
                                .px(px(8.0))
                                .py(px(2.0))
                                .rounded(px(3.0))
                                .bg(c(theme::BG_ELEVATED))
                                .border_1()
                                .border_color(c(theme::BORDER))
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_PRIMARY))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(theme::BG_HOVER)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, window, cx| {
                                        this.open_modal(ActiveModal::PatchBytes(sel_va), window, cx);
                                    }),
                                )
                                .child("Patch Bytes (P)"),
                        )
                        .child(
                            div()
                                .id("hex-export-btn")
                                .px(px(8.0))
                                .py(px(2.0))
                                .rounded(px(3.0))
                                .bg(c(theme::ACCENT_DIM))
                                .border_1()
                                .border_color(c(theme::ACCENT))
                                .text_size(px(10.5))
                                .text_color(c(theme::ACCENT))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(theme::BG_HOVER)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.export_patched_binary(cx);
                                    }),
                                )
                                .child("Export Patched"),
                        ),
                ),
        )
        // Column header
        .child(
            div()
                .h(px(22.0))
                .px(px(12.0))
                .bg(c(theme::BG_PANEL))
                .border_b_1()
                .border_color(c(theme::BORDER))
                .flex()
                .items_center()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .text_color(c(theme::TEXT_MUTED))
                .child(
                    div()
                        .w(px(100.0))
                        .child("OFFSET"),
                )
                .child(
                    div()
                        .w(px(110.0))
                        .child("VA"),
                )
                .child(
                    div()
                        .w(px(390.0))
                        .child("00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F"),
                )
                .child("ASCII"),
        )
        // Virtualized hex rows
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(
                    uniform_list("hex-dump-list", total_rows, move |range: Range<usize>, _w, cx| {
                let mut rows = Vec::with_capacity(range.len());
                let ws_ref = entity.read(cx);
                let Some(analysis) = &ws_ref.state.analysis else {
                    return rows;
                };
                let data = &analysis.image.data;
                let patches = &ws_ref.state.annotations.patches;
                let active_off = ws_ref
                    .state
                    .hex_selected_offset
                    .or_else(|| analysis.image.va_to_offset(ws_ref.state.current_va));

                for row_idx in range {
                    let off = row_idx * 16;
                    let end = (off + 16).min(data.len());
                    let va = analysis.image.offset_to_va(off).unwrap_or(off as u64);
                    let is_sel_row = active_off.is_some_and(|a| a >= off && a < off + 16);

                    let mut hex_str = String::with_capacity(50);
                    let mut ascii_str = String::with_capacity(16);
                    let mut row_patched = false;
                    for i in 0..16 {
                        if i == 8 {
                            hex_str.push(' ');
                        }
                        if off + i < end {
                            let b_va = va + i as u64;
                            let mut byte = data[off + i];
                            for p in patches {
                                if b_va >= p.va && (b_va - p.va) < p.patched.len() as u64 {
                                    byte = p.patched[(b_va - p.va) as usize];
                                    row_patched = true;
                                }
                            }
                            hex_str.push_str(&format!("{byte:02X} "));
                            let ch = if (0x20..=0x7E).contains(&byte) {
                                byte as char
                            } else {
                                '.'
                            };
                            ascii_str.push(ch);
                        } else {
                            hex_str.push_str("   ");
                            ascii_str.push(' ');
                        }
                    }

                    let entity_click = entity.clone();
                    rows.push(
                        div()
                            .id(("hex-row", row_idx))
                            .h(px(20.0))
                            .px(px(12.0))
                            .flex()
                            .items_center()
                            .bg(if is_sel_row {
                                c(theme::BG_SELECTED)
                            } else if row_idx % 2 == 1 {
                                c(theme::BG_ROW_ALT)
                            } else {
                                c(theme::BG_BASE)
                            })
                            .font_family(theme::FONT_MONO)
                            .text_size(px(11.5))
                            .cursor_pointer()
                            .hover(|st| st.bg(c(theme::BG_HOVER)))
                            .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                entity_click.update(cx, |this, cx| {
                                    this.state.hex_selected_offset = Some(off);
                                    if let Some(a) = &this.state.analysis
                                        && let Some(target_va) = a.image.offset_to_va(off)
                                    {
                                        this.state.current_va = target_va;
                                    }
                                    cx.notify();
                                });
                            })
                            .child(
                                div()
                                    .w(px(100.0))
                                    .text_color(c(theme::TEXT_MUTED))
                                    .child(format!("{off:08X}")),
                            )
                            .child(
                                div()
                                    .w(px(110.0))
                                    .text_color(c(theme::SYN_ADDRESS))
                                    .child(format!("{va:08X}")),
                            )
                            .child(
                                div()
                                    .w(px(390.0))
                                    .text_color(if row_patched {
                                        c(theme::STATUS_WARN)
                                    } else {
                                        c(theme::TEXT_PRIMARY)
                                    })
                                    .child(hex_str),
                            )
                            .child(
                                div()
                                    .text_color(c(theme::SYN_STRING))
                                    .child(ascii_str),
                            )
                            .into_any_element(),
                    );
                }
                rows
            })
            .track_scroll(scroll)
            .size_full(),
                ),
        )
        .into_any_element()
}
