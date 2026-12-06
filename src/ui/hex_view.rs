use std::ops::Range;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled, Window, div, px,
    uniform_list,
};

use crate::ui::state::ActiveModal;
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{BinaryImage, BytePatch};

const BYTE_CELL_W: f32 = 19.0;
const ASCII_CELL_W: f32 = 7.5;

fn effective_byte_at(
    img: &BinaryImage,
    patches: &[BytePatch],
    offset: usize,
) -> (u8, bool, Option<u64>) {
    let raw = img.data.get(offset).copied().unwrap_or(0);
    let va = img.offset_to_va(offset);
    if let Some(b_va) = va {
        for p in patches {
            if b_va >= p.va && (b_va - p.va) < p.patched.len() as u64 {
                return (p.patched[(b_va - p.va) as usize], true, Some(b_va));
            }
        }
    }
    (raw, false, va)
}

pub fn render_hex_view(
    ws: &mut VoidWorkspace,
    _window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let Some(analysis) = &ws.state.analysis else {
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
            .child("Load a binary to inspect raw hex bytes")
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
            .bg(c(t.bg_base))
            .font_family(theme::FONT_MONO)
            .text_size(px(11.5))
            .text_color(c(t.text_muted))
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
    let sym_at_sel = ws.state.resolve_name_at_va(sel_va);
    let patch_count = ws.state.annotations.patches.len();

    // Decode 32 bytes at cursor for the Live Data Inspector strip
    let mut eff = [0u8; 32];
    let avail = (data.len() - sel_off).min(32);
    for (i, slot) in eff.iter_mut().enumerate().take(avail) {
        let (b, _, _) = effective_byte_at(&analysis.image, &ws.state.annotations.patches, sel_off + i);
        *slot = b;
    }

    let u8_v = eff[0];
    let i8_v = eff[0] as i8;
    let u16_v = if avail >= 2 {
        u16::from_le_bytes([eff[0], eff[1]])
    } else {
        0
    };
    let i16_v = u16_v as i16;
    let u32_v = if avail >= 4 {
        u32::from_le_bytes([eff[0], eff[1], eff[2], eff[3]])
    } else {
        0
    };
    let i32_v = u32_v as i32;
    let f32_v = f32::from_bits(u32_v);
    let u64_v = if avail >= 8 {
        u64::from_le_bytes([
            eff[0], eff[1], eff[2], eff[3], eff[4], eff[5], eff[6], eff[7],
        ])
    } else {
        0
    };
    let i64_v = u64_v as i64;
    let f64_v = f64::from_bits(u64_v);
    let utf8_preview = decode_utf8_preview(&eff[..avail]);
    let utf16_preview = decode_utf16le_preview(&eff[..avail]);
    let asm_preview = analysis
        .function_at(sel_va)
        .and_then(|f| analysis.disasm_by_func.get(&f.va))
        .and_then(|insns| {
            insns
                .binary_search_by_key(&sel_va, |ins| ins.va)
                .ok()
                .and_then(|idx| insns.get(idx))
        })
        .map(|ins| {
            if ins.operands.is_empty() {
                ins.mnemonic.clone()
            } else {
                format!("{} {}", ins.mnemonic, ins.operands)
            }
        });

    let is_wide_va = analysis.image.image_base > 0xFFFF_FFFF || sel_va > 0xFFFF_FFFF;
    let va_col_w = if is_wide_va { 82.0 } else { 66.0 };

    let scroll = ws.state.hex_scroll.clone();
    let entity = cx.entity().clone();

    div()
        .flex_1()
        .min_h_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Sleek 26px Hex Header
        .child(
            div()
                .h(px(26.0))
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .overflow_hidden()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .min_w_0()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child("HEX"),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(c(t.accent))
                                .child(format!("0x{sel_off:08X}")),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(c(t.syn_address))
                                .child(format!("VA 0x{sel_va:X}")),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(c(t.syn_string))
                                .child(sec_name),
                        )
                        .children(sym_at_sel.map(|sn| {
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.syn_symbol))
                                .child(sn)
                        }))
                        .children((patch_count > 0).then(|| {
                            div()
                                .flex_shrink_0()
                                .text_size(px(9.5))
                                .text_color(c(t.status_warn))
                                .child(format!("{patch_count}P"))
                        })),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(hex_btn(
                            t,
                            "hex-patch-btn",
                            "Patch",
                            false,
                            cx.listener(move |this, _ev, window, cx| {
                                this.open_modal(ActiveModal::PatchBytes(sel_va), window, cx);
                            }),
                        ))
                        .child(hex_btn(
                            t,
                            "hex-export-btn",
                            "Export",
                            patch_count > 0,
                            cx.listener(|this, _ev, _w, cx| {
                                this.export_patched_binary(cx);
                            }),
                        )),
                ),
        )
        // Pixel-aligned Column Header (fits <=585 logical px so ALL 16 bytes + 16 ASCII fit unclipped!)
        .child(
            div()
                .h(px(20.0))
                .px(px(6.0))
                .bg(c(t.bg_panel))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .overflow_hidden()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_muted))
                .child(div().w(px(62.0)).flex_shrink_0().child("OFFSET"))
                .child(div().w(px(va_col_w)).flex_shrink_0().child("VA"))
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .children((0..16usize).map(|col| {
                            let mut cell = div()
                                .w(px(BYTE_CELL_W))
                                .flex()
                                .justify_center()
                                .child(format!("{col:02X}"));
                            if col == 8 {
                                cell = cell.ml(px(6.0));
                            }
                            cell
                        })),
                )
                .child(div().ml(px(8.0)).flex_shrink_0().child("ASCII")),
        )
        // Virtualized Hex Grid (individual clickable bytes + exact per-byte patch tint)
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(
                    uniform_list(
                        "hex-dump-list",
                        total_rows,
                        move |range: Range<usize>, _w, cx| {
                            let mut rows = Vec::with_capacity(range.len());
                            let ws_ref = entity.read(cx);
                            let Some(analysis) = &ws_ref.state.analysis else {
                                return rows;
                            };
                            let pal = theme::p();
                            let img = &analysis.image;
                            let data_len = img.data.len();
                            let patches = &ws_ref.state.annotations.patches;
                            let active_off = ws_ref
                                .state
                                .hex_selected_offset
                                .or_else(|| img.va_to_offset(ws_ref.state.current_va));

                            for row_idx in range {
                                let off = row_idx * 16;
                                let end = (off + 16).min(data_len);
                                let row_va = img.offset_to_va(off).unwrap_or(off as u64);
                                let is_sel_row =
                                    active_off.is_some_and(|a| a >= off && a < off + 16);

                                let mut hex_cells = div().flex_shrink_0().flex().items_center();
                                let mut ascii_cells =
                                    div().ml(px(8.0)).flex_shrink_0().flex().items_center();

                                for i in 0..16usize {
                                    let byte_off = off + i;
                                    let is_sel_byte = active_off == Some(byte_off);
                                    if byte_off < end {
                                        let (byte, is_patched, b_va) =
                                            effective_byte_at(img, patches, byte_off);
                                        let byte_col = if is_sel_byte {
                                            pal.text_primary
                                        } else if is_patched {
                                            pal.status_warn
                                        } else if byte == 0x00 {
                                            pal.text_muted
                                        } else if (0x20..=0x7E).contains(&byte) {
                                            pal.text_primary
                                        } else {
                                            pal.text_secondary
                                        };

                                        let e_b = entity.clone();
                                        let cell_id = (row_idx << 5) | i;
                                        let mut hcell = div()
                                            .id(("hex-b", cell_id))
                                            .w(px(BYTE_CELL_W))
                                            .h(px(18.0))
                                            .rounded(px(2.0))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_color(c(byte_col))
                                            .cursor_pointer()
                                            .hover(|st| st.bg(c(pal.bg_hover)));
                                        if i == 8 {
                                            hcell = hcell.ml(px(6.0));
                                        }
                                        if is_sel_byte {
                                            hcell = hcell
                                                .bg(c(pal.accent_dim))
                                                .border_1()
                                                .border_color(c(pal.accent));
                                        } else if is_patched {
                                            hcell = hcell.bg(ca(pal.status_warn, 0x22));
                                        }
                                        hcell = hcell
                                            .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                                cx.stop_propagation();
                                                e_b.update(cx, |this, cx| {
                                                    this.state.hex_selected_offset = Some(byte_off);
                                                    if let Some(v) = b_va {
                                                        this.state.current_va = v;
                                                    }
                                                    cx.notify();
                                                });
                                            })
                                            .child(format!("{byte:02X}"));
                                        hex_cells = hex_cells.child(hcell);

                                        let ch = if (0x20..=0x7E).contains(&byte) {
                                            byte as char
                                        } else {
                                            '.'
                                        };
                                        let ascii_col = if is_sel_byte {
                                            pal.text_primary
                                        } else if is_patched {
                                            pal.status_warn
                                        } else if (0x20..=0x7E).contains(&byte) {
                                            pal.syn_string
                                        } else {
                                            pal.text_muted
                                        };
                                        let e_a = entity.clone();
                                        let mut acell = div()
                                            .id(("hex-a", cell_id))
                                            .w(px(ASCII_CELL_W))
                                            .h(px(18.0))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_color(c(ascii_col))
                                            .cursor_pointer();
                                        if is_sel_byte {
                                            acell = acell.bg(c(pal.accent_dim));
                                        } else if is_patched {
                                            acell = acell.bg(ca(pal.status_warn, 0x20));
                                        }
                                        acell = acell
                                            .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                                cx.stop_propagation();
                                                e_a.update(cx, |this, cx| {
                                                    this.state.hex_selected_offset = Some(byte_off);
                                                    if let Some(v) = b_va {
                                                        this.state.current_va = v;
                                                    }
                                                    cx.notify();
                                                });
                                            })
                                            .child(ch.to_string());
                                        ascii_cells = ascii_cells.child(acell);
                                    } else {
                                        let mut pad = div().w(px(BYTE_CELL_W));
                                        if i == 8 {
                                            pad = pad.ml(px(6.0));
                                        }
                                        hex_cells = hex_cells.child(pad);
                                        ascii_cells = ascii_cells.child(div().w(px(ASCII_CELL_W)));
                                    }
                                }

                                let e_row = entity.clone();
                                rows.push(
                                    div()
                                        .id(("hex-row", row_idx))
                                        .h(px(20.0))
                                        .px(px(6.0))
                                        .overflow_hidden()
                                        .flex()
                                        .items_center()
                                        .bg(if is_sel_row {
                                            c(pal.bg_sync)
                                        } else if row_idx % 2 == 1 {
                                            c(pal.bg_row_alt)
                                        } else {
                                            c(pal.bg_base)
                                        })
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                                            e_row.update(cx, |this, cx| {
                                                this.state.hex_selected_offset = Some(off);
                                                if let Some(a) = &this.state.analysis
                                                    && let Some(tv) = a.image.offset_to_va(off)
                                                {
                                                    this.state.current_va = tv;
                                                }
                                                cx.notify();
                                            });
                                        })
                                        .child(
                                            div()
                                                .w(px(62.0))
                                                .flex_shrink_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_size(px(10.0))
                                                .text_color(c(pal.text_muted))
                                                .child(format!("{off:08X}")),
                                        )
                                        .child(
                                            div()
                                                .w(px(va_col_w))
                                                .flex_shrink_0()
                                                .overflow_hidden()
                                                .whitespace_nowrap()
                                                .text_size(px(10.0))
                                                .text_color(c(pal.syn_address))
                                                .child(if is_wide_va {
                                                    format!("{row_va:X}")
                                                } else {
                                                    format!("{row_va:08X}")
                                                }),
                                        )
                                        .child(hex_cells)
                                        .child(ascii_cells)
                                        .into_any_element(),
                                );
                            }
                            rows
                        },
                    )
                    .track_scroll(scroll)
                    .size_full(),
                ),
        )
        // Docked Live Data Inspector Strip (signed, unsigned, float, double, UTF-8, UTF-16LE)
        .child(
            div()
                .px(px(10.0))
                .py(px(6.0))
                .bg(c(t.bg_surface))
                .border_t_1()
                .border_color(c(t.border))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_x(px(14.0))
                        .gap_y(px(2.0))
                        .child(insp_kv(t, "u8", &format!("{u8_v} (0x{u8_v:02X})")))
                        .child(insp_kv(t, "i8", &format!("{i8_v}")))
                        .child(insp_kv(t, "u16", &format!("{u16_v} (0x{u16_v:04X})")))
                        .child(insp_kv(t, "i16", &format!("{i16_v}")))
                        .child(insp_kv(t, "u32", &format!("{u32_v} (0x{u32_v:08X})")))
                        .child(insp_kv(t, "i32", &format!("{i32_v}")))
                        .child(insp_kv(t, "f32", &format_float(f32_v as f64))),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_x(px(14.0))
                        .gap_y(px(2.0))
                        .child(insp_kv(t, "u64", &format!("0x{u64_v:016X}")))
                        .child(insp_kv(t, "i64", &format!("{i64_v}")))
                        .child(insp_kv(t, "f64", &format_float(f64_v)))
                        .child(insp_kv(t, "UTF-8", &utf8_preview))
                        .child(insp_kv(t, "UTF-16LE", &utf16_preview))
                        .children(asm_preview.map(|asm| insp_kv(t, "ASM", &asm))),
                ),
        )
        .into_any_element()
}

fn insp_kv(t: &ThemePalette, k: &'static str, v: &str) -> impl IntoElement + use<> {
    div()
        .flex()
        .items_center()
        .gap(px(4.0))
        .child(div().text_color(c(t.text_muted)).child(k))
        .child(div().text_color(c(t.text_primary)).child(v.to_string()))
}

fn format_float(v: f64) -> String {
    if v.is_nan() {
        "NaN".to_string()
    } else if v.is_infinite() {
        if v.is_sign_positive() { "+inf" } else { "-inf" }.to_string()
    } else if v.abs() >= 1e6 || (v != 0.0 && v.abs() < 1e-4) {
        format!("{v:.3e}")
    } else {
        format!("{v:.5}")
    }
}

fn decode_utf8_preview(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let slice = &bytes[..end.min(20)];
    let mut out = String::with_capacity(24);
    out.push('"');
    for &b in slice {
        if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
        } else {
            out.push('.');
        }
    }
    out.push('"');
    out
}

fn decode_utf16le_preview(bytes: &[u8]) -> String {
    let mut clean = String::with_capacity(14);
    for chunk in bytes.chunks_exact(2).take(12) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        if (0x20..=0x7E).contains(&u) {
            clean.push(u as u8 as char);
        } else {
            clean.push('.');
        }
    }
    format!("\"{clean}\"")
}

fn hex_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    accent: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px(px(6.0))
        .py(px(1.0))
        .rounded(px(2.0))
        .bg(if accent {
            c(t.accent_dim)
        } else {
            c(t.bg_panel)
        })
        .border_1()
        .border_color(if accent { c(t.border_active) } else { c(t.border) })
        .text_size(px(10.0))
        .text_color(if accent {
            c(t.text_primary)
        } else {
            c(t.text_secondary)
        })
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}
