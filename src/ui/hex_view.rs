use std::cell::{Cell, RefCell};
use std::ops::Range;

use gpui::prelude::*;
use gpui::{
    ClipboardItem, Context, CursorStyle, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, ScrollHandle, StatefulInteractiveElement, Styled, Window, div, px, uniform_list,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ui::state::{ActiveModal, BottomTab};
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{AobMatch, BinaryImage, BytePatch};

const PRIMARY_CTA_BLUE: u32 = 0x3A76F0;
const PRIMARY_CTA_BLUE_HOVER: u32 = 0x4C86F7;

thread_local! {
    /// Per-binary endianness override: `(binary_fingerprint, little_endian)`.
    static ENDIAN_OVERRIDE: Cell<Option<(u64, bool)>> = const { Cell::new(None) };
    /// User toggle for docked live Data Inspector strip (avoids duplicating right sidebar when collapsed).
    static SHOW_DECODE_STRIP: Cell<bool> = const { Cell::new(true) };
    /// Horizontal scroll handle used only when pane width falls below compact grid width.
    static HEX_HSCROLL: RefCell<ScrollHandle> = RefCell::new(ScrollHandle::new());
}

fn estimate_center_width(ws: &VoidWorkspace, window: &Window) -> f32 {
    let vw: f32 = window.viewport_size().width.into();
    let left = if ws.state.show_sidebar {
        ws.state.sidebar_width + 5.0
    } else {
        0.0
    };
    let right = if ws.state.show_inspector {
        ws.state.inspector_width + 5.0
    } else {
        0.0
    };
    (vw - left - right).max(260.0)
}

#[derive(Clone, Copy)]
struct HexGridMetrics {
    pad_x: f32,
    offset_w: f32,
    va_w: f32,
    va_digits: usize,
    byte_w: f32,
    ascii_w: f32,
    mid_gap: f32,
    ascii_gap: f32,
    text_px: f32,
    meta_px: f32,
    total_w: f32,
}

fn compute_grid_metrics(va_digits: usize, compact: bool) -> HexGridMetrics {
    let (pad_x, offset_w, va_w, byte_w, ascii_w, mid_gap, ascii_gap, text_px, meta_px) = if compact
    {
        let vw = if va_digits >= 16 {
            98.0
        } else if va_digits >= 12 {
            70.0
        } else {
            56.0
        };
        (4.0, 52.0, vw, 16.0, 6.2, 3.5, 5.0, 9.5, 9.0)
    } else {
        let vw = if va_digits >= 16 {
            108.0
        } else if va_digits >= 12 {
            78.0
        } else {
            62.0
        };
        (6.0, 58.0, vw, 18.0, 7.0, 5.0, 7.0, 10.5, 10.0)
    };
    let total_w = pad_x * 2.0
        + offset_w
        + va_w
        + 16.0 * byte_w
        + mid_gap
        + ascii_gap
        + 16.0 * ascii_w
        + 4.0;
    HexGridMetrics {
        pad_x,
        offset_w,
        va_w,
        va_digits,
        byte_w,
        ascii_w,
        mid_gap,
        ascii_gap,
        text_px,
        meta_px,
        total_w,
    }
}

fn binary_fingerprint(img: &BinaryImage) -> u64 {
    img.image_base
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (img.data.len() as u64)
        ^ ((img.sections.len() as u64) << 32)
}

fn effective_endian(img: &BinaryImage) -> bool {
    let fp = binary_fingerprint(img);
    ENDIAN_OVERRIDE.with(|c| match c.get() {
        Some((saved_fp, le)) if saved_fp == fp => le,
        _ => img.little_endian,
    })
}

/// Resolve the effective byte at file `offset`.
/// Iterates `patches` in **reverse** so the latest overlapping patch wins, matching `project::apply_patches`.
fn effective_byte_at(
    img: &BinaryImage,
    patches: &[BytePatch],
    offset: usize,
) -> (u8, bool, Option<u64>) {
    let raw = img.data.get(offset).copied().unwrap_or(0);
    let va = img.offset_to_va(offset);
    if let Some(b_va) = va {
        for p in patches.iter().rev() {
            if b_va >= p.va && (b_va - p.va) < p.patched.len() as u64 {
                return (p.patched[(b_va - p.va) as usize], true, Some(b_va));
            }
        }
    }
    (raw, false, va)
}

/// Pre-index all patches affecting file offsets `[vis_start, vis_end)` (last patch wins).
fn build_visible_patch_map(
    img: &BinaryImage,
    patches: &[BytePatch],
    vis_start: usize,
    vis_end: usize,
) -> FxHashMap<usize, u8> {
    let mut map = FxHashMap::default();
    if patches.is_empty() || vis_start >= vis_end {
        return map;
    }
    for p in patches {
        if let Some(base_off) = img.va_to_offset(p.va) {
            let p_end = base_off.saturating_add(p.patched.len());
            if p_end <= vis_start || base_off >= vis_end {
                continue;
            }
            let lo = base_off.max(vis_start);
            let hi = p_end.min(vis_end);
            for off in lo..hi {
                map.insert(off, p.patched[off - base_off]);
            }
        } else {
            for (i, &b) in p.patched.iter().enumerate() {
                if let Some(off) = img.va_to_offset(p.va.wrapping_add(i as u64))
                    && off >= vis_start
                    && off < vis_end
                {
                    map.insert(off, b);
                }
            }
        }
    }
    map
}

/// Pre-index AOB match byte offsets inside `[vis_start, vis_end)` for subtle hit highlighting.
fn build_visible_aob_set(
    matches: &[AobMatch],
    vis_start: usize,
    vis_end: usize,
) -> FxHashSet<usize> {
    let mut set = FxHashSet::default();
    if matches.is_empty() || vis_start >= vis_end {
        return set;
    }
    for m in matches {
        let len = m.matched_bytes.len().max(1);
        let m_end = m.file_offset.saturating_add(len);
        if m_end <= vis_start || m.file_offset >= vis_end {
            continue;
        }
        let lo = m.file_offset.max(vis_start);
        let hi = m_end.min(vis_end);
        for off in lo..hi {
            set.insert(off);
        }
    }
    set
}

fn va_hex_digits(img: &BinaryImage) -> usize {
    let max_va = img
        .sections
        .iter()
        .map(|s| s.va.saturating_add(s.size.max(s.file_size)))
        .max()
        .unwrap_or(img.image_base)
        .max(img.image_base);
    if max_va > 0xFFFF_FFFF_FFFF {
        16
    } else if max_va > 0xFFFF_FFFF {
        12
    } else {
        8
    }
}

pub fn render_hex_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let Some(analysis) = &ws.state.analysis else {
        return div()
            .flex_1()
            .h_full()
            .w_full()
            .bg(c(t.bg_base))
            .flex()
            .items_center()
            .justify_center()
            .p(px(24.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .font_family(theme::FONT_UI)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(13.0))
                            .text_color(c(t.text_primary))
                            .child("No binary loaded"),
                    )
                    .child(
                        div()
                            .font_family(theme::FONT_UI)
                            .text_size(px(11.5))
                            .text_color(c(t.text_muted))
                            .child("Open an executable or library to inspect and patch raw bytes."),
                    )
                    .child(
                        div()
                            .id("hex-empty-open")
                            .mt(px(4.0))
                            .h(px(28.0))
                            .px(px(14.0))
                            .rounded(px(4.0))
                            .bg(c(PRIMARY_CTA_BLUE))
                            .flex()
                            .items_center()
                            .font_family(theme::FONT_UI)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(11.0))
                            .text_color(c(0xFFFFFF))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(PRIMARY_CTA_BLUE_HOVER)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.open_binary_dialog(cx);
                                }),
                            )
                            .child("Open Binary"),
                    ),
            )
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
            .font_family(theme::FONT_UI)
            .text_size(px(11.5))
            .text_color(c(t.text_muted))
            .child("Binary contains 0 bytes")
            .into_any_element();
    }

    let img = &analysis.image;
    let fp = binary_fingerprint(img);
    let is_le = effective_endian(img);
    let show_decode = SHOW_DECODE_STRIP.with(|c| c.get());
    let can_undo = !ws.state.undo_stack.is_empty();
    let can_redo = !ws.state.redo_stack.is_empty();

    let total_rows = data.len().div_ceil(16);
    let sel_off = ws
        .state
        .hex_selected_offset
        .or_else(|| img.va_to_offset(ws.state.current_va))
        .unwrap_or(0)
        .min(data.len().saturating_sub(1));

    // Preserve Option<u64> so unmapped file offsets never fabricate fake VAs
    let sel_va: Option<u64> = img.offset_to_va(sel_off);
    let sec_name = img
        .section_at_offset(sel_off)
        .map(|s| s.name.clone())
        .unwrap_or_else(|| "unmapped".to_string());
    let sym_at_sel = sel_va.and_then(|v| ws.state.resolve_name_at_va(v));
    let patch_count = ws.state.annotations.patches.len();

    // Decode up to 32 bytes at cursor for Live Data Inspector & Copy actions
    let mut eff = [0u8; 32];
    let avail = (data.len() - sel_off).min(32);
    for (i, slot) in eff.iter_mut().enumerate().take(avail) {
        let (b, _, _) = effective_byte_at(img, &ws.state.annotations.patches, sel_off + i);
        *slot = b;
    }

    // Current 16-byte aligned row bytes for quick Copy Hex / Copy C
    let row_start = (sel_off / 16) * 16;
    let row_end = (row_start + 16).min(data.len());
    let mut row_bytes = Vec::with_capacity(row_end - row_start);
    for off in row_start..row_end {
        row_bytes.push(effective_byte_at(img, &ws.state.annotations.patches, off).0);
    }
    let copy_hex_str = row_bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let copy_c_str = format!(
        "const uint8_t bytes[{}] = {{ {} }};",
        row_bytes.len(),
        row_bytes
            .iter()
            .map(|b| format!("0x{b:02X}"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    let u8_v = eff[0];
    let i8_v = eff[0] as i8;
    let u16_str = if avail >= 2 {
        let v = if is_le {
            u16::from_le_bytes([eff[0], eff[1]])
        } else {
            u16::from_be_bytes([eff[0], eff[1]])
        };
        format!("{v} (0x{v:04X})")
    } else {
        "—".to_string()
    };
    let i16_str = if avail >= 2 {
        let v = if is_le {
            i16::from_le_bytes([eff[0], eff[1]])
        } else {
            i16::from_be_bytes([eff[0], eff[1]])
        };
        format!("{v}")
    } else {
        "—".to_string()
    };
    let (u32_str, i32_str, f32_str) = if avail >= 4 {
        let b4 = [eff[0], eff[1], eff[2], eff[3]];
        let u = if is_le {
            u32::from_le_bytes(b4)
        } else {
            u32::from_be_bytes(b4)
        };
        (
            format!("{u} (0x{u:08X})"),
            format!("{}", u as i32),
            format_float(f32::from_bits(u) as f64),
        )
    } else {
        ("—".to_string(), "—".to_string(), "—".to_string())
    };
    let (u64_str, i64_str, f64_str) = if avail >= 8 {
        let b8 = [
            eff[0], eff[1], eff[2], eff[3], eff[4], eff[5], eff[6], eff[7],
        ];
        let u = if is_le {
            u64::from_le_bytes(b8)
        } else {
            u64::from_be_bytes(b8)
        };
        (
            format!("0x{u:016X}"),
            format!("{}", u as i64),
            format_float(f64::from_bits(u)),
        )
    } else {
        ("—".to_string(), "—".to_string(), "—".to_string())
    };

    let utf8_preview = decode_utf8_preview(&eff[..avail]);
    let utf16_label = if is_le { "UTF-16LE" } else { "UTF-16BE" };
    let utf16_preview = decode_utf16_preview(&eff[..avail], is_le);

    // Instruction lookup including mid-instruction byte offsets (`+0xN`)
    let asm_preview = sel_va.and_then(|v| {
        let func = analysis.function_at(v)?;
        let insns = analysis.disasm_by_func.get(&func.va)?;
        let (ins, delta) = match insns.binary_search_by_key(&v, |ins| ins.va) {
            Ok(idx) => (insns.get(idx)?, 0u64),
            Err(idx) if idx > 0 => {
                let prev = insns.get(idx - 1)?;
                let len = prev.bytes.len().max(1) as u64;
                if v < prev.va.saturating_add(len) {
                    (prev, v - prev.va)
                } else {
                    return None;
                }
            }
            Err(_) => return None,
        };
        let text = if ins.operands.is_empty() {
            ins.mnemonic.clone()
        } else {
            format!("{} {}", ins.mnemonic, ins.operands)
        };
        if delta > 0 {
            Some(format!("{text} (+0x{delta:x})"))
        } else {
            Some(text)
        }
    });

    let center_w = estimate_center_width(ws, window);
    let va_digits = va_hex_digits(img);
    let std_metrics = compute_grid_metrics(va_digits, false);
    let gm = if center_w >= std_metrics.total_w {
        std_metrics
    } else {
        compute_grid_metrics(va_digits, true)
    };
    let needs_hscroll = center_w < gm.total_w;
    let show_goto_btn = center_w >= 760.0;
    let show_undo_btns = can_undo || can_redo || center_w >= 700.0;
    let compact_va_prefix = center_w < 540.0;

    let scroll = ws.state.hex_scroll.clone();
    let entity = cx.entity().clone();

    let col_header = div()
        .h(px(21.0))
        .flex_shrink_0()
        .w_full()
        .when(needs_hscroll, |d| d.min_w(px(gm.total_w)).w(px(gm.total_w)))
        .px(px(gm.pad_x))
        .bg(c(t.bg_panel))
        .border_b_1()
        .border_color(c(t.border))
        .flex()
        .items_center()
        .font_family(theme::FONT_MONO)
        .text_size(px(if needs_hscroll { 9.0 } else { 9.5 }))
        .text_color(c(t.text_muted))
        .child(div().w(px(gm.offset_w)).flex_shrink_0().child("OFFSET"))
        .child(div().w(px(gm.va_w)).flex_shrink_0().child("VA"))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .children((0..16usize).map(|col| {
                    let mut cell = div()
                        .w(px(gm.byte_w))
                        .flex()
                        .justify_center()
                        .child(format!("{col:02X}"));
                    if col == 8 {
                        cell = cell.ml(px(gm.mid_gap));
                    }
                    cell
                })),
        )
        .child(div().ml(px(gm.ascii_gap)).flex_shrink_0().child("ASCII"));

    let hex_list = uniform_list(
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
            let vis_start = range.start.saturating_mul(16);
            let vis_end = range.end.saturating_mul(16).min(data_len);
            let patch_map = build_visible_patch_map(
                img,
                &ws_ref.state.annotations.patches,
                vis_start,
                vis_end,
            );
            let aob_set = build_visible_aob_set(&ws_ref.state.aob_matches, vis_start, vis_end);
            let active_off = ws_ref
                .state
                .hex_selected_offset
                .or_else(|| img.va_to_offset(ws_ref.state.current_va));
            let unmapped_dashes = if gm.va_digits >= 16 {
                "----------------"
            } else if gm.va_digits >= 12 {
                "------------"
            } else {
                "--------"
            };

            for row_idx in range {
                let off = row_idx * 16;
                let end = (off + 16).min(data_len);
                let row_va = img.offset_to_va(off);
                let is_sel_row = active_off.is_some_and(|a| a >= off && a < off + 16);

                let mut hex_cells = div().flex_shrink_0().flex().items_center();
                let mut ascii_cells = div()
                    .ml(px(gm.ascii_gap))
                    .flex_shrink_0()
                    .flex()
                    .items_center();

                for i in 0..16usize {
                    let byte_off = off + i;
                    let is_sel_byte = active_off == Some(byte_off);
                    if byte_off < end {
                        let (byte, is_patched) = if let Some(&pb) = patch_map.get(&byte_off) {
                            (pb, true)
                        } else {
                            (img.data[byte_off], false)
                        };
                        let is_aob = aob_set.contains(&byte_off);
                        let b_va = img.offset_to_va(byte_off);

                        let byte_col = if is_sel_byte {
                            pal.text_primary
                        } else if is_patched {
                            pal.status_warn
                        } else if is_aob {
                            pal.accent_warm
                        } else if byte == 0x00 {
                            pal.text_muted
                        } else if (0x20..=0x7E).contains(&byte) {
                            pal.text_primary
                        } else {
                            pal.text_secondary
                        };

                        let e_b = entity.clone();
                        let cell_id = (row_idx << 5) | i;
                        // Always reserve 1px border (transparent when unselected) so glyphs never jitter!
                        let mut hcell = div()
                            .id(("hex-b", cell_id))
                            .w(px(gm.byte_w))
                            .h(px(18.0))
                            .rounded(px(2.0))
                            .border_1()
                            .border_color(if is_sel_byte {
                                c(pal.accent)
                            } else {
                                ca(pal.accent, 0)
                            })
                            .bg(if is_sel_byte {
                                c(pal.accent_dim)
                            } else if is_patched {
                                ca(pal.status_warn, 0x22)
                            } else if is_aob {
                                ca(pal.accent_warm, 0x24)
                            } else {
                                ca(pal.bg_base, 0)
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(c(byte_col))
                            .cursor_pointer()
                            .hover(|st| st.bg(c(pal.bg_hover)));
                        if i == 8 {
                            hcell = hcell.ml(px(gm.mid_gap));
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
                        } else if is_aob {
                            pal.accent_warm
                        } else if (0x20..=0x7E).contains(&byte) {
                            pal.syn_string
                        } else {
                            pal.text_muted
                        };
                        let e_a = entity.clone();
                        let acell = div()
                            .id(("hex-a", cell_id))
                            .w(px(gm.ascii_w))
                            .h(px(18.0))
                            .bg(if is_sel_byte {
                                c(pal.accent_dim)
                            } else if is_patched {
                                ca(pal.status_warn, 0x20)
                            } else if is_aob {
                                ca(pal.accent_warm, 0x22)
                            } else {
                                ca(pal.bg_base, 0)
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(c(ascii_col))
                            .cursor_pointer()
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
                        let mut pad = div().w(px(gm.byte_w));
                        if i == 8 {
                            pad = pad.ml(px(gm.mid_gap));
                        }
                        hex_cells = hex_cells.child(pad);
                        ascii_cells = ascii_cells.child(div().w(px(gm.ascii_w)));
                    }
                }

                let va_cell = match row_va {
                    Some(v) => {
                        let text = if gm.va_digits >= 16 {
                            format!("{v:016X}")
                        } else if gm.va_digits >= 12 {
                            format!("{v:X}")
                        } else {
                            format!("{v:08X}")
                        };
                        div()
                            .w(px(gm.va_w))
                            .flex_shrink_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_size(px(gm.meta_px))
                            .text_color(c(pal.syn_address))
                            .child(text)
                    }
                    None => div()
                        .w(px(gm.va_w))
                        .flex_shrink_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_size(px(gm.meta_px))
                        .text_color(c(pal.text_muted))
                        .child(unmapped_dashes),
                };

                let e_row = entity.clone();
                rows.push(
                    div()
                        .id(("hex-row", row_idx))
                        .h(px(20.0))
                        .w_full()
                        .px(px(gm.pad_x))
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
                        .text_size(px(gm.text_px))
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
                                .w(px(gm.offset_w))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(gm.meta_px))
                                .text_color(c(pal.text_muted))
                                .child(format!("{off:08X}")),
                        )
                        .child(va_cell)
                        .child(hex_cells)
                        .child(ascii_cells)
                        .into_any_element(),
                );
            }
            rows
        },
    )
    .track_scroll(scroll)
    .size_full();

    let mut root = div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Standard 26px Hex Header (responsive right actions so section name never truncates)
        .child(
            div()
                .h(px(26.0))
                .flex_shrink_0()
                .px(px(7.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(5.0))
                .overflow_hidden()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .min_w_0()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .child("Hex"),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(c(t.accent))
                                .child(format!("0x{sel_off:08X}")),
                        )
                        .child(match sel_va {
                            Some(v) => div()
                                .flex_shrink_0()
                                .text_color(c(t.syn_address))
                                .child(if compact_va_prefix {
                                    format!("0x{v:X}")
                                } else {
                                    format!("VA 0x{v:X}")
                                }),
                            None => div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_UI)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child("unmapped"),
                        })
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(if sel_va.is_some() {
                                    c(t.syn_string)
                                } else {
                                    c(t.text_muted)
                                })
                                .child(sec_name),
                        )
                        .children(sym_at_sel.map(|sn| {
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.syn_symbol))
                                .child(sn)
                        }))
                        .when(patch_count > 0, |d| {
                            d.child(
                                div()
                                    .id("hex-patches-chip")
                                    .flex_shrink_0()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(ca(t.status_warn, 0x22))
                                    .border_1()
                                    .border_color(ca(t.status_warn, 0x70))
                                    .font_family(theme::FONT_UI)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_size(px(9.5))
                                    .text_color(c(t.status_warn))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(ca(t.status_warn, 0x38)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.state.show_bottom = true;
                                            this.state.bottom_tab = BottomTab::Patches;
                                            cx.notify();
                                        }),
                                    )
                                    .child(format!(
                                        "{patch_count} {}",
                                        if patch_count == 1 { "patch" } else { "patches" }
                                    )),
                            )
                        }),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(1.5))
                        .child(hex_ghost_btn(
                            t,
                            "hex-endian-btn",
                            if is_le { "LE" } else { "BE" },
                            !is_le,
                            true,
                            true,
                            cx.listener(move |_this, _ev, _w, cx| {
                                ENDIAN_OVERRIDE.with(|c| c.set(Some((fp, !is_le))));
                                cx.notify();
                            }),
                        ))
                        .when(show_goto_btn, |d| {
                            d.child(hex_ghost_btn(
                                t,
                                "hex-goto-btn",
                                "GoTo",
                                false,
                                false,
                                true,
                                cx.listener(|this, _ev, win, cx| {
                                    this.open_modal(ActiveModal::GoTo, win, cx);
                                }),
                            ))
                        })
                        .when(show_undo_btns, |d| {
                            d.child(hex_ghost_btn(
                                t,
                                "hex-undo-btn",
                                "Undo",
                                false,
                                false,
                                can_undo,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.undo(cx);
                                }),
                            ))
                            .child(hex_ghost_btn(
                                t,
                                "hex-redo-btn",
                                "Redo",
                                false,
                                false,
                                can_redo,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.redo(cx);
                                }),
                            ))
                        })
                        .child(div().w(px(1.0)).h(px(12.0)).mx(px(1.5)).bg(c(t.border_subtle)))
                        .child(hex_ghost_btn(
                            t,
                            "hex-copy-btn",
                            "Copy",
                            false,
                            false,
                            true,
                            cx.listener(move |this, _ev, _w, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    copy_hex_str.clone(),
                                ));
                                this.set_status("Copied 16-byte hex row", false, cx);
                            }),
                        ))
                        .child(hex_ghost_btn(
                            t,
                            "hex-copy-c-btn",
                            "Copy C",
                            false,
                            false,
                            true,
                            cx.listener(move |this, _ev, _w, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    copy_c_str.clone(),
                                ));
                                this.set_status("Copied C byte array", false, cx);
                            }),
                        ))
                        .child(hex_ghost_btn(
                            t,
                            "hex-decode-btn",
                            "Decode",
                            show_decode,
                            false,
                            true,
                            cx.listener(|_this, _ev, _w, cx| {
                                SHOW_DECODE_STRIP.with(|c| c.set(!c.get()));
                                cx.notify();
                            }),
                        ))
                        .child(div().w(px(1.0)).h(px(12.0)).mx(px(1.5)).bg(c(t.border_subtle)))
                        .child(hex_ghost_btn(
                            t,
                            "hex-patch-btn",
                            "Patch",
                            false,
                            false,
                            sel_va.is_some(),
                            cx.listener(move |this, _ev, window, cx| {
                                if let Some(va) = sel_va {
                                    this.open_modal(ActiveModal::PatchBytes(va), window, cx);
                                }
                            }),
                        ))
                        .child(hex_ghost_btn(
                            t,
                            "hex-export-btn",
                            "Export",
                            patch_count > 0,
                            false,
                            true,
                            cx.listener(|this, _ev, _w, cx| {
                                this.export_patched_binary(cx);
                            }),
                        )),
                ),
        );

    // Mount uniform_list with a guaranteed definite vertical height (no nested flex_col inside overflow_x_scroll)
    if needs_hscroll {
        let h_scroll = HEX_HSCROLL.with(|h| h.borrow().clone());
        let h_off_x = h_scroll.offset().x;
        root = root
            .child(
                div()
                    .h(px(21.0))
                    .flex_shrink_0()
                    .w_full()
                    .overflow_hidden()
                    .bg(c(t.bg_panel))
                    .child(col_header.ml(h_off_x)),
            )
            .child(
                div()
                    .id("hex-hscroll")
                    .track_scroll(&h_scroll)
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .overflow_x_scroll()
                    .child(
                        div()
                            .min_w_full()
                            .w(px(gm.total_w))
                            .h_full()
                            .child(hex_list),
                    ),
            );
    } else {
        root = root.child(col_header).child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(hex_list),
        );
    }

    root
        // Collapsible Docked Live Data Inspector Strip (endian-aware, EOF `—`, real UTF-8/UTF-16)
        .when(show_decode, |d| {
            d.child(
                div()
                    .flex_shrink_0()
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
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_x(px(14.0))
                            .gap_y(px(2.0))
                            .child(insp_kv(t, "u8", &format!("{u8_v} (0x{u8_v:02X})")))
                            .child(insp_kv(t, "i8", &format!("{i8_v}")))
                            .child(insp_kv(t, "u16", &u16_str))
                            .child(insp_kv(t, "i16", &i16_str))
                            .child(insp_kv(t, "u32", &u32_str))
                            .child(insp_kv(t, "i32", &i32_str))
                            .child(insp_kv(t, "f32", &f32_str)),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_x(px(14.0))
                            .gap_y(px(2.0))
                            .child(insp_kv(t, "u64", &u64_str))
                            .child(insp_kv(t, "i64", &i64_str))
                            .child(insp_kv(t, "f64", &f64_str))
                            .child(insp_kv(t, "UTF-8", &utf8_preview))
                            .child(insp_kv(t, utf16_label, &utf16_preview))
                            .children(asm_preview.map(|asm| {
                                div()
                                    .min_w_0()
                                    .max_w(px(320.0))
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_color(c(t.text_muted))
                                            .child("ASM"),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .text_color(c(t.syn_ctrl))
                                            .child(asm),
                                    )
                            })),
                    ),
            )
        })
        .into_any_element()
}

fn insp_kv(t: &ThemePalette, k: &'static str, v: &str) -> impl IntoElement + use<> {
    div()
        .flex()
        .items_center()
        .gap(px(4.0))
        .whitespace_nowrap()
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

/// Decodes valid multi-byte UTF-8 scalars (stopping at NUL, capping at 20 chars), substituting `.`
/// for control characters and invalid byte sequences.
fn decode_utf8_preview(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let mut rest = &bytes[..end];
    let mut out = String::with_capacity(28);
    let mut count = 0usize;
    out.push('"');
    while !rest.is_empty() && count < 20 {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                for ch in valid.chars() {
                    if count >= 20 {
                        break;
                    }
                    out.push(if ch.is_control() { '.' } else { ch });
                    count += 1;
                }
                break;
            }
            Err(err) => {
                let good_len = err.valid_up_to();
                if good_len > 0
                    && let Ok(valid) = std::str::from_utf8(&rest[..good_len])
                {
                    for ch in valid.chars() {
                        if count >= 20 {
                            break;
                        }
                        out.push(if ch.is_control() { '.' } else { ch });
                        count += 1;
                    }
                }
                if count >= 20 {
                    break;
                }
                out.push('.');
                count += 1;
                let skip = err.error_len().unwrap_or(rest.len() - good_len).max(1);
                rest = &rest[(good_len + skip).min(rest.len())..];
            }
        }
    }
    out.push('"');
    out
}

/// Decodes valid UTF-16LE or UTF-16BE code units including surrogate pairs, stopping at NUL.
fn decode_utf16_preview(bytes: &[u8], little_endian: bool) -> String {
    let mut units = Vec::with_capacity(14);
    for chunk in bytes.chunks_exact(2).take(14) {
        let u = if little_endian {
            u16::from_le_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], chunk[1]])
        };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let mut clean = String::with_capacity(16);
    for r in char::decode_utf16(units).take(12) {
        match r {
            Ok(ch) if !ch.is_control() => clean.push(ch),
            _ => clean.push('.'),
        }
    }
    format!("\"{clean}\"")
}

fn hex_ghost_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    active: bool,
    mono: bool,
    enabled: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let mut el = div()
        .id(id)
        .h(px(20.0))
        .px(px(4.5))
        .rounded(px(4.0))
        .bg(if enabled && active {
            ca(t.accent, 0x26)
        } else {
            ca(t.bg_panel, 0x00)
        })
        .border_1()
        .border_color(if enabled && active {
            ca(t.accent, 0x80)
        } else {
            ca(t.border, 0x00)
        })
        .flex()
        .items_center()
        .justify_center()
        .font_family(if mono { theme::FONT_MONO } else { theme::FONT_UI })
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(9.5))
        .whitespace_nowrap()
        .text_color(if !enabled {
            ca(t.text_muted, 0x80)
        } else if active {
            c(t.accent)
        } else {
            c(t.text_secondary)
        })
        .child(label);

    if enabled {
        el = el
            .cursor_pointer()
            .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
            .on_mouse_down(MouseButton::Left, on_click);
    } else {
        el = el.cursor(CursorStyle::Arrow);
    }
    el
}
