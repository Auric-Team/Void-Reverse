use std::cell::{Cell, RefCell};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::ops::Range;
use std::sync::Arc;

use gpui::{
    ClipboardItem, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, PathBuilder, Styled, Window, canvas, div, point, px, uniform_list,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ui::state::{ActiveModal, DisasmRow, ViewMode, WorkspaceState};
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{Architecture, InsnKind, Instruction, XrefKind};

pub(crate) const PANE_HEADER_H_PX: f32 = 26.0;
pub(crate) const VIEW_ROW_H_PX: f32 = 21.0;
pub(crate) const PRIMARY_BLUE_BG: u32 = 0x3A76F0;
pub(crate) const PRIMARY_BLUE_HOVER: u32 = 0x4C86F7;
pub(crate) const PRIMARY_BLUE_BORDER: u32 = 0x76A7FF;

const COL_HDR_H_PX: f32 = 18.0;
const MAX_FLOW_LANES: usize = 6;
const LANE_STRIDE_PX: f32 = 8.0;

thread_local! {
    static DISASM_PREP_CACHE: RefCell<Option<(DisasmPrepKey, Arc<DisasmPrep>)>> =
        const { RefCell::new(None) };
    static USER_OVERRIDDEN_SPLIT_BYTES: Cell<bool> = const { Cell::new(false) };
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DisasmPrepKey {
    analysis_ptr: usize,
    func_va: Option<u64>,
    rows_len: usize,
    first_va: u64,
    last_va: u64,
    patches_len: usize,
    patches_hash: u64,
    max_lanes: usize,
    ptr_size: u32,
    is_fixed_4_arch: bool,
}

#[derive(Debug, Clone)]
struct JumpArc {
    from_row: usize,
    to_row: usize,
    min_row: usize,
    max_row: usize,
    lane: usize,
    is_cond: bool,
    is_back: bool,
    from_va: u64,
    to_va: u64,
}

struct DisasmPrep {
    arcs: Vec<JumpArc>,
    dropped_arcs: usize,
    lane_count: usize,
    va_to_row: FxHashMap<u64, usize>,
    stack_deltas: Vec<Option<i64>>,
    patched_vas: FxHashSet<u64>,
    max_va: u64,
    is_fixed_4_arch: bool,
}

fn row_va(row: &DisasmRow) -> u64 {
    match row {
        DisasmRow::FuncHeader { va, .. } | DisasmRow::Insn { va, .. } => *va,
    }
}

fn compute_prep_key(s: &WorkspaceState, max_lanes: usize) -> DisasmPrepKey {
    let analysis_ptr = s
        .analysis
        .as_ref()
        .map_or(0, |a| Arc::as_ptr(&a.image) as usize);
    let (ptr_size, is_fixed_4_arch) = s.analysis.as_ref().map_or((8, false), |a| {
        (
            a.image.arch.pointer_size(),
            matches!(a.image.arch, Architecture::AArch64 | Architecture::Arm32),
        )
    });

    let mut hasher = DefaultHasher::new();
    for p in &s.annotations.patches {
        p.va.hash(&mut hasher);
        p.patched.len().hash(&mut hasher);
    }

    DisasmPrepKey {
        analysis_ptr,
        func_va: s.selected_func_va,
        rows_len: s.disasm_rows.len(),
        first_va: s.disasm_rows.first().map_or(0, row_va),
        last_va: s.disasm_rows.last().map_or(0, row_va),
        patches_len: s.annotations.patches.len(),
        patches_hash: hasher.finish(),
        max_lanes,
        ptr_size,
        is_fixed_4_arch,
    }
}

fn get_or_prepare_disasm_metadata(s: &WorkspaceState, max_lanes: usize) -> Arc<DisasmPrep> {
    let key = compute_prep_key(s, max_lanes);
    DISASM_PREP_CACHE.with(|cell| {
        if let Some((cached_key, cached_prep)) = cell.borrow().as_ref()
            && *cached_key == key
        {
            return cached_prep.clone();
        }
        let prep = Arc::new(prepare_disasm_metadata(
            s,
            max_lanes,
            key.ptr_size as i64,
            key.is_fixed_4_arch,
        ));
        *cell.borrow_mut() = Some((key, prep.clone()));
        prep
    })
}

fn prepare_disasm_metadata(
    s: &WorkspaceState,
    max_lanes: usize,
    ptr_size: i64,
    is_fixed_4_arch: bool,
) -> DisasmPrep {
    let rows = &s.disasm_rows;
    let mut va_to_row: FxHashMap<u64, usize> = FxHashMap::default();
    va_to_row.reserve(rows.len());
    let mut max_va: u64 = 0;

    for (idx, row) in rows.iter().enumerate() {
        let va = row_va(row);
        if va > max_va {
            max_va = va;
        }
        if let DisasmRow::Insn { va, .. } = row {
            va_to_row.insert(*va, idx);
        }
    }

    // Collect intra-function jump arcs for inline flow gutter
    let mut raw_arcs: Vec<JumpArc> = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        if let DisasmRow::Insn { va, insn, .. } = row
            && matches!(insn.kind, InsnKind::Branch | InsnKind::CondBranch)
            && let Some(tv) = insn.branch_target
            && let Some(&to_row) = va_to_row.get(&tv)
            && to_row != idx
        {
            let min_row = idx.min(to_row);
            let max_row = idx.max(to_row);
            raw_arcs.push(JumpArc {
                from_row: idx,
                to_row,
                min_row,
                max_row,
                lane: 0,
                is_cond: matches!(insn.kind, InsnKind::CondBranch),
                is_back: to_row < idx,
                from_va: *va,
                to_va: tv,
            });
        }
    }

    // Shorter arcs sit on inner lanes closest to the address column
    raw_arcs.sort_by_key(|a| (a.max_row - a.min_row, a.min_row));
    let mut dropped_arcs = 0usize;
    if raw_arcs.len() > 512 {
        dropped_arcs += raw_arcs.len() - 512;
        raw_arcs.truncate(512);
    }

    let mut lane_intervals: [Vec<(usize, usize)>; MAX_FLOW_LANES] = Default::default();
    let mut arcs = Vec::with_capacity(raw_arcs.len());
    let mut max_used_lane: Option<usize> = None;
    let lane_cap = max_lanes.min(MAX_FLOW_LANES);

    for mut arc in raw_arcs {
        let mut placed = false;
        for (lane, intervals) in lane_intervals.iter_mut().take(lane_cap).enumerate() {
            let collides = intervals
                .iter()
                .any(|&(a, b)| !(arc.max_row < a || arc.min_row > b));
            if !collides {
                intervals.push((arc.min_row, arc.max_row));
                arc.lane = lane;
                max_used_lane = Some(max_used_lane.map_or(lane, |m| m.max(lane)));
                placed = true;
                break;
            }
        }
        if placed {
            arcs.push(arc);
        } else {
            dropped_arcs += 1;
        }
    }

    let lane_count = max_used_lane.map_or(0, |m| m + 1);

    // Cumulative stack pointer delta estimation per row (architecture pointer width aware)
    let mut stack_deltas = Vec::with_capacity(rows.len());
    let mut cur_sp: i64 = 0;
    for row in rows {
        match row {
            DisasmRow::FuncHeader { .. } => {
                cur_sp = 0;
                stack_deltas.push(None);
            }
            DisasmRow::Insn { insn, .. } => {
                let delta = if insn.stack_delta != 0 {
                    insn.stack_delta as i64
                } else {
                    estimate_insn_sp_delta(insn, ptr_size)
                };
                cur_sp = cur_sp.saturating_add(delta);
                stack_deltas.push(Some(cur_sp));
            }
        }
    }

    // Track instructions overlapping any byte patch using merged sorted intervals (O((R+P) log P))
    let mut patched_vas = FxHashSet::default();
    if !s.annotations.patches.is_empty() {
        let mut intervals: Vec<(u64, u64)> = s
            .annotations
            .patches
            .iter()
            .filter(|p| !p.patched.is_empty())
            .map(|p| (p.va, p.va.saturating_add(p.patched.len() as u64)))
            .collect();
        intervals.sort_unstable_by_key(|&(start, _)| start);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
        for (start, end) in intervals {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                if end > last.1 {
                    last.1 = end;
                }
            } else {
                merged.push((start, end));
            }
        }

        if !merged.is_empty() {
            for row in rows {
                if let DisasmRow::Insn { va, insn, .. } = row {
                    let end = va.saturating_add(insn.bytes.len().max(1) as u64);
                    let pos = merged.partition_point(|&(_, m_end)| m_end <= *va);
                    if let Some(&(m_start, _)) = merged.get(pos)
                        && m_start < end
                    {
                        patched_vas.insert(*va);
                    }
                }
            }
        }
    }

    DisasmPrep {
        arcs,
        dropped_arcs,
        lane_count,
        va_to_row,
        stack_deltas,
        patched_vas,
        max_va,
        is_fixed_4_arch,
    }
}

fn estimate_insn_sp_delta(insn: &Instruction, ptr_size: i64) -> i64 {
    let m = insn.mnemonic.to_ascii_lowercase();
    let op = insn.operands.to_ascii_lowercase();
    match m.as_str() {
        "push" | "pushf" | "pushfd" | "pushfq" => -ptr_size,
        "pop" | "popf" | "popfd" | "popfq" => ptr_size,
        "pusha" | "pushad" => -(ptr_size * 8),
        "popa" | "popad" => ptr_size * 8,
        "sub" => {
            if op.starts_with("sp, sp,") || op.starts_with("rsp,") || op.starts_with("esp,") {
                parse_imm_suffix(&op).map(|v| -v).unwrap_or(0)
            } else {
                0
            }
        }
        "add" => {
            if op.starts_with("sp, sp,") || op.starts_with("rsp,") || op.starts_with("esp,") {
                parse_imm_suffix(&op).unwrap_or(0)
            } else {
                0
            }
        }
        "stp" | "str" if op.contains("[sp,") && op.ends_with('!') => {
            parse_bracket_imm(&op).unwrap_or(0)
        }
        "ldp" | "ldr" if op.contains("[sp],") => parse_imm_suffix(&op).unwrap_or(0),
        _ => 0,
    }
}

fn parse_imm_suffix(s: &str) -> Option<i64> {
    let tok = s.split(',').next_back()?.trim().trim_start_matches('#');
    parse_signed_hex_or_dec(tok)
}

fn parse_bracket_imm(s: &str) -> Option<i64> {
    let lb = s.find('[')?;
    let rb = s.find(']')?;
    let inner = &s[lb + 1..rb];
    parse_imm_suffix(inner)
}

fn parse_signed_hex_or_dec(tok: &str) -> Option<i64> {
    let raw = tok.trim();
    let (neg, body) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest.trim())
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest.trim())
    } else {
        (false, raw)
    };
    let val = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else if let Some(hex) = body.strip_suffix('h').or_else(|| body.strip_suffix('H')) {
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        i64::from_str_radix(hex, 16).ok()?
    } else {
        body.parse::<i64>().ok()?
    };
    Some(if neg { val.saturating_neg() } else { val })
}

pub(crate) fn format_compact_va(va: u64) -> String {
    if va > 0xFFFF_FFFF {
        format!("{va:x}")
    } else {
        format!("{va:08x}")
    }
}

/// Computes a pixel width large enough for `max_va` (minimum 8 hex digits, up to 16)
/// so 64-bit user/kernel VAs never clip and rows never shift across the 2^32 boundary.
pub(crate) fn va_col_width(max_va: u64, font_size_px: f32, pad_px: f32) -> f32 {
    let digits = if max_va > 0xFFFF_FFFF {
        let bits = 64 - max_va.leading_zeros();
        bits.div_ceil(4).max(8) as usize
    } else {
        8
    };
    (digits as f32) * (font_size_px * 0.62) + pad_px
}

/// Shared sleek ghost pane-header button (`FONT_UI`, `4px` radius, clean disabled handling).
pub(crate) fn pane_action_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    active: bool,
    enabled: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let mut el = div()
        .id(id)
        .h(px(19.0))
        .px(px(6.0))
        .flex_shrink_0()
        .rounded(px(4.0))
        .border_1()
        .border_color(if !enabled {
            ca(t.border_subtle, 0x00)
        } else if active {
            ca(t.accent, 0x66)
        } else {
            ca(t.border, 0x00)
        })
        .bg(if !enabled {
            ca(t.bg_surface, 0x00)
        } else if active {
            ca(t.accent, 0x24)
        } else {
            ca(t.bg_surface, 0x00)
        })
        .flex()
        .items_center()
        .font_family(theme::FONT_UI)
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_size(px(10.0))
        .text_color(if !enabled {
            ca(t.text_muted, 0x80)
        } else if active {
            c(t.text_primary)
        } else {
            c(t.text_secondary)
        })
        .whitespace_nowrap()
        .child(label);

    if enabled {
        el = el
            .cursor_pointer()
            .hover(move |st| {
                if active {
                    st.bg(ca(t.accent, 0x34))
                } else {
                    st.bg(c(t.bg_hover)).text_color(c(t.text_primary))
                }
            })
            .on_mouse_down(MouseButton::Left, on_click);
    }
    el
}

/// Unified empty-pane placeholder with a primary `Open Binary` button when no binary is loaded.
pub(crate) fn render_empty_pane_state(
    t: &ThemePalette,
    id: &'static str,
    has_analysis: bool,
    msg_no_binary: &'static str,
    msg_no_selection: &'static str,
    cx: &mut Context<VoidWorkspace>,
) -> gpui::AnyElement {
    let mut inner = div()
        .flex()
        .flex_col()
        .items_center()
        .gap(px(10.0))
        .px(px(20.0))
        .child(
            div()
                .font_family(theme::FONT_UI)
                .text_size(px(12.0))
                .text_color(c(t.text_muted))
                .child(if has_analysis {
                    msg_no_selection
                } else {
                    msg_no_binary
                }),
        );

    if !has_analysis {
        inner = inner.child(
            div()
                .id(id)
                .h(px(28.0))
                .px(px(12.0))
                .rounded(px(5.0))
                .bg(c(PRIMARY_BLUE_BG))
                .border_1()
                .border_color(ca(PRIMARY_BLUE_BORDER, 0x66))
                .flex()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::SEMIBOLD)
                .text_size(px(11.5))
                .text_color(c(0xFFFFFF))
                .cursor_pointer()
                .hover(|st| st.bg(c(PRIMARY_BLUE_HOVER)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _ev, _w, cx| this.open_binary_dialog(cx)),
                )
                .child("Open Binary"),
        );
    }

    div()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .w_full()
        .h_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(c(t.bg_base))
        .child(inner)
        .into_any_element()
}

pub fn render_disasm_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let row_count = ws.state.disasm_rows.len();
    if row_count == 0 {
        return render_empty_pane_state(
            t,
            "disasm-empty-open",
            ws.state.analysis.is_some(),
            "Open a binary to inspect disassembly",
            "Select a function in the sidebar to inspect disassembly",
            cx,
        );
    }

    let scroll = ws.state.disasm_scroll.clone();
    let entity = cx.entity().clone();
    let win_w: f32 = window.viewport_size().width.into();
    let in_split = matches!(ws.state.view_mode, ViewMode::Split);
    let user_overrode_split_bytes = USER_OVERRIDDEN_SPLIT_BYTES.with(Cell::get);
    let auto_hide_bytes = in_split && win_w < 1440.0 && !user_overrode_split_bytes;
    let show_bytes = ws.state.show_bytes_in_disasm && !auto_hide_bytes;
    let show_delta = ws.state.show_stack_delta;
    let sync_on = ws.state.sync_views;
    let show_split_auto_comments = in_split && win_w >= 1360.0 && !show_bytes;
    let selected_tok = ws.state.selected_token.clone();
    let cc_label = ws.state.calling_convention_label();
    let insn_count = row_count.saturating_sub(1);

    let func_name = ws
        .state
        .selected_func_va
        .and_then(|va| {
            ws.state
                .analysis
                .as_ref()
                .and_then(|a| a.function_at(va))
                .map(|f| ws.state.display_func_name(f).to_string())
                .or_else(|| ws.state.resolve_name_at_va(va))
        })
        .unwrap_or_else(|| "Disassembly".to_string());

    let prep = get_or_prepare_disasm_metadata(
        &ws.state,
        if in_split { 3 } else { MAX_FLOW_LANES },
    );
    let lane_stride = if in_split { 5.5 } else { LANE_STRIDE_PX };
    let gutter_w = if prep.lane_count > 0 {
        (prep.lane_count as f32) * lane_stride + 8.0
    } else {
        0.0
    };
    let font_sz = if in_split { 10.5 } else { 11.5 };
    let addr_w = va_col_width(prep.max_va, font_sz, 6.0);
    let bytes_w = if prep.is_fixed_4_arch { 82.0 } else { 136.0 };
    let mnem_w = if in_split { 54.0 } else { 68.0 };
    let prep_list = prep.clone();

    let mut header_right = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(px(2.0));

    if prep.dropped_arcs > 0 {
        header_right = header_right.child(
            div()
                .px(px(5.0))
                .py(px(1.0))
                .mr(px(2.0))
                .rounded(px(3.0))
                .bg(ca(t.status_warn, 0x1A))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.0))
                .text_color(c(t.status_warn))
                .whitespace_nowrap()
                .child(format!("+{} arcs", prep.dropped_arcs)),
        );
    }

    if let Some(tok) = selected_tok {
        header_right = header_right.child(
            div()
                .id("disasm-clear-tok")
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
            "disasm-toggle-bytes",
            "Bytes",
            show_bytes,
            true,
            cx.listener(move |this, _ev, _w, cx| {
                if in_split {
                    USER_OVERRIDDEN_SPLIT_BYTES.with(|c| c.set(true));
                }
                this.state.show_bytes_in_disasm = !show_bytes;
                cx.notify();
            }),
        ))
        .child(pane_action_btn(
            t,
            "disasm-toggle-delta",
            "SP",
            show_delta,
            true,
            cx.listener(|this, _ev, _w, cx| {
                this.state.show_stack_delta = !this.state.show_stack_delta;
                cx.notify();
            }),
        ))
        .child(pane_action_btn(
            t,
            "disasm-toggle-sync",
            "Sync",
            sync_on,
            true,
            cx.listener(|this, _ev, _w, cx| {
                this.state.sync_views = !this.state.sync_views;
                cx.notify();
            }),
        ));

    let func_title = div()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .text_ellipsis()
        .whitespace_nowrap()
        .font_family(theme::FONT_MONO)
        .text_size(px(10.5))
        .text_color(c(t.accent))
        .child(func_name);

    let mut header_left = div()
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
                .child(if in_split { "ASM" } else { "Disasm" }),
        )
        .child(func_title);
    if !in_split {
        header_left = header_left.child(
            div()
                .flex_shrink_0()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_muted))
                .child(format!("{cc_label} · {insn_count} insns")),
        );
    }

    // Subtle column header strip aligned with row columns
    let mut col_hdr = div()
        .h(px(COL_HDR_H_PX))
        .w_full()
        .pl(px(if in_split { 6.0 } else { 8.0 }))
        .pr(px(if in_split { 6.0 } else { 10.0 }))
        .bg(c(t.bg_base))
        .border_b_1()
        .border_color(c(t.border_subtle))
        .flex()
        .items_center()
        .gap(px(if in_split { 4.0 } else { 6.0 }))
        .overflow_hidden()
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(9.0))
        .text_color(c(t.text_muted));

    if gutter_w > 0.0 {
        col_hdr = col_hdr.child(div().w(px(gutter_w)).flex_shrink_0());
    }
    col_hdr = col_hdr.child(div().w(px(addr_w)).flex_shrink_0().child("ADDRESS"));
    if show_bytes {
        col_hdr = col_hdr.child(div().w(px(bytes_w)).flex_shrink_0().child("BYTES"));
    }
    if show_delta {
        col_hdr = col_hdr.child(div().w(px(36.0)).flex_shrink_0().child("SP"));
    }
    col_hdr = col_hdr
        .child(div().w(px(mnem_w)).flex_shrink_0().child("MNEM"))
        .child(div().flex_1().min_w_0().child("OPERANDS"));

    div()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .w_full()
        .h_full()
        .overflow_hidden()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Standard 26px pane header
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
                .child(header_left)
                .child(header_right),
        )
        .child(col_hdr)
        // Virtualized instruction list (100% uniform 21px row height — zero scroll drift)
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(
                    uniform_list(
                        "disasm-list",
                        row_count,
                        move |range: Range<usize>, _w, cx| {
                            let mut items = Vec::with_capacity(range.len());
                            let ws_ref = entity.read(cx);
                            let s = &ws_ref.state;
                            let pal = theme::p();
                            for idx in range {
                                if let Some(row) = s.disasm_rows.get(idx) {
                                    items.push(render_disasm_row(
                                        s,
                                        pal,
                                        idx,
                                        row,
                                        show_bytes,
                                        show_delta,
                                        in_split,
                                        show_split_auto_comments,
                                        addr_w,
                                        bytes_w,
                                        mnem_w,
                                        lane_stride,
                                        &prep_list,
                                        &entity,
                                    ));
                                }
                            }
                            items
                        },
                    )
                    .track_scroll(scroll)
                    .size_full(),
                ),
        )
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_disasm_row(
    s: &WorkspaceState,
    t: &ThemePalette,
    idx: usize,
    row: &DisasmRow,
    show_bytes: bool,
    show_delta: bool,
    in_split: bool,
    show_split_auto_comments: bool,
    addr_w: f32,
    bytes_w: f32,
    mnem_w: f32,
    lane_stride: f32,
    prep: &DisasmPrep,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::AnyElement {
    match row {
        DisasmRow::FuncHeader {
            va,
            name,
            size,
            xref_count,
        } => {
            let va = *va;
            let proto = if in_split {
                None
            } else {
                Some(s.function_prototype(va))
            };
            let e_xref = entity.clone();
            let e_rename = entity.clone();
            let va_hdr = format_compact_va(va);

            let proc_name_el = div()
                .id(("dis-hdr-name", idx))
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .text_color(c(t.syn_symbol))
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |ev, window, cx| {
                    if ev.click_count >= 2 {
                        cx.stop_propagation();
                        e_rename.update(cx, |this, cx| {
                            this.open_modal(ActiveModal::Rename(va), window, cx);
                        });
                    }
                })
                .child(name.clone());

            let mut left = div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .min_w_0()
                .flex_1()
                .pr(px(6.0))
                .overflow_hidden()
                .child(
                    div()
                        .w(px(addr_w))
                        .flex_shrink_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_color(c(t.syn_address))
                        .child(va_hdr),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_color(c(t.syn_keyword))
                        .child("proc"),
                )
                .child(proc_name_el);

            if let Some(p) = proto {
                left = left.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_size(px(10.0))
                        .text_color(c(t.syn_comment))
                        .child(format!("; {p}")),
                );
            }

            // Strictly VIEW_ROW_H_PX (21px) so uniform_list height calculation never drifts
            div()
                .id(("dis-hdr", idx))
                .h(px(VIEW_ROW_H_PX))
                .w_full()
                .px(px(6.0))
                .bg(c(t.bg_panel))
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .overflow_hidden()
                .font_family(theme::FONT_MONO)
                .text_size(px(if in_split { 10.5 } else { 11.0 }))
                .child(left)
                .child(
                    div()
                        .flex_shrink_0()
                        .pl(px(2.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .text_size(px(9.5))
                        .child(
                            div()
                                .text_color(c(t.text_muted))
                                .child(format!("0x{size:x}B")),
                        )
                        .child(
                            div()
                                .id(("dis-hdr-xref", idx))
                                .px(px(4.0))
                                .rounded(px(3.0))
                                .text_color(if *xref_count > 0 {
                                    c(t.accent)
                                } else {
                                    c(t.text_muted)
                                })
                                .cursor_pointer()
                                .hover(|st| st.bg(c(t.bg_hover)))
                                .on_mouse_down(MouseButton::Left, move |_ev, window, cx| {
                                    cx.stop_propagation();
                                    e_xref.update(cx, |this, cx| {
                                        this.open_modal(ActiveModal::Xrefs(va), window, cx);
                                    });
                                })
                                .child(format!("X:{xref_count}")),
                        ),
                )
                .into_any_element()
        }

        DisasmRow::Insn {
            va,
            insn,
            is_target,
        } => {
            let va = *va;
            let selected = s.current_va == va;
            let is_synced = s.sync_views && s.synced_vas.contains(&va);
            let is_patched = prep.patched_vas.contains(&va);

            let bg = if selected {
                c(t.bg_selected)
            } else if is_synced {
                c(t.bg_sync)
            } else if idx % 2 == 1 {
                c(t.bg_row_alt)
            } else {
                c(t.bg_base)
            };

            let left_bar_col = if selected {
                c(t.accent)
            } else if is_synced {
                ca(t.accent, 0x99)
            } else if is_patched {
                c(t.status_warn)
            } else {
                ca(t.border, 0)
            };

            let mnem_lower = insn.mnemonic.to_ascii_lowercase();
            let is_padding = matches!(mnem_lower.as_str(), "int3" | "nop" | "ud2" | "brk");
            let mnem_col = if is_padding {
                t.text_muted
            } else {
                match insn.kind {
                    InsnKind::Call
                    | InsnKind::Branch
                    | InsnKind::CondBranch
                    | InsnKind::Return => t.syn_ctrl,
                    InsnKind::DataTransfer => t.syn_load_store,
                    InsnKind::Arithmetic => t.syn_arith,
                    InsnKind::System => t.status_warn,
                    InsnKind::Nop => t.text_muted,
                    InsnKind::Normal | InsnKind::Invalid => t.text_primary,
                }
            };

            let target_va = insn.branch_target;
            let target_display = target_va.map(|tv| {
                if let Some(sym) = s.resolve_name_at_va(tv) {
                    (sym, t.syn_symbol)
                } else if let Some(ref resolved) = insn.resolved_target_name {
                    (resolved.clone(), t.syn_symbol)
                } else if prep.va_to_row.contains_key(&tv) {
                    (format!("loc_{tv:X}"), t.syn_label)
                } else if let Some(f) = s.analysis.as_ref().and_then(|a| a.function_at(tv)) {
                    let fname = s.display_func_name(f);
                    if tv == f.va {
                        (fname.to_string(), t.syn_symbol)
                    } else {
                        (format!("{fname}+0x{:x}", tv - f.va), t.syn_symbol)
                    }
                } else if matches!(insn.kind, InsnKind::Call | InsnKind::Branch) {
                    (format!("sub_{tv:X}"), t.syn_symbol)
                } else {
                    (format!("0x{tv:X}"), t.syn_symbol)
                }
            });

            // Build clean non-redundant comment / XREF annotation
            let user_comment = s.annotations.comments.get(&va).cloned();
            let has_user_comment = user_comment.is_some();
            let (comment_text, comment_col, xref_modal_va) = if let Some(uc) = user_comment {
                (Some(uc), t.accent_warm, None)
            } else if let Some(ref raw_cmt) = insn.comment
                && !is_redundant_va_comment(raw_cmt, target_va)
            {
                let col = if raw_cmt.starts_with('"') {
                    t.syn_string
                } else {
                    t.syn_comment
                };
                (Some(raw_cmt.clone()), col, None)
            } else if let Some(mref) = insn.mem_ref
                && let Some(st) = s.string_at_va(mref)
            {
                (
                    Some(format!("\"{}\"", escape_inline_str(&st.value, 48))),
                    t.syn_string,
                    None,
                )
            } else if let Some(mref) = insn.mem_ref
                && let Some(sym) = s.resolve_name_at_va(mref)
            {
                (Some(sym), t.syn_symbol, None)
            } else if *is_target
                && let Some(xrefs) = s.analysis.as_ref().and_then(|a| a.xrefs_to.get(&va))
                && !xrefs.is_empty()
            {
                let first = &xrefs[0];
                let kind_tag = match first.kind {
                    XrefKind::Call => "call",
                    XrefKind::Jump => "jmp",
                    XrefKind::CondJump => "jcc",
                    XrefKind::DataRead => "r",
                    XrefKind::DataWrite => "w",
                    XrefKind::AddressLoad => "lea",
                    XrefKind::StringRef => "str",
                };
                let extra = if xrefs.len() > 1 {
                    format!(" +{}", xrefs.len() - 1)
                } else {
                    String::new()
                };
                (
                    Some(format!("xref {:x} ({kind_tag}){extra}", first.from_va)),
                    t.syn_comment,
                    Some(va),
                )
            } else {
                (None, t.syn_comment, None)
            };

            let render_comment = comment_text.is_some()
                && (!in_split
                    || has_user_comment
                    || (show_split_auto_comments && xref_modal_va.is_none()));

            let entity_row = entity.clone();
            let entity_copy = entity.clone();
            let copy_text = if insn.operands.is_empty() {
                format!("0x{va:x}: {}", insn.mnemonic)
            } else {
                format!("0x{va:x}: {} {}", insn.mnemonic, insn.operands)
            };
            let selected_tok = s.selected_token.as_deref();

            let mut row_div = div()
                .id(("dis-row", idx))
                .h(px(VIEW_ROW_H_PX))
                .w_full()
                .pl(px(if in_split { 4.0 } else { 6.0 }))
                .pr(px(if in_split { 6.0 } else { 10.0 }))
                .flex()
                .items_center()
                .gap(px(if in_split { 4.0 } else { 6.0 }))
                .overflow_hidden()
                .bg(bg)
                .border_l_2()
                .border_color(left_bar_col)
                .font_family(theme::FONT_MONO)
                .text_size(px(if in_split { 10.5 } else { 11.5 }))
                .cursor_pointer()
                .hover(|st| st.bg(c(t.bg_hover)))
                .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                    entity_row.update(cx, |this, cx| {
                        this.select_disasm_va(va, cx);
                    });
                })
                .on_mouse_down(MouseButton::Right, move |_ev, _w, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(copy_text.clone()));
                    entity_copy.update(cx, |this, cx| {
                        this.select_disasm_va(va, cx);
                        this.set_status(format!("Copied instruction at 0x{va:x}"), false, cx);
                    });
                });

            // 1. Inline IDA/x64dbg branch-flow arrow gutter
            if prep.lane_count > 0 {
                row_div = row_div.child(render_flow_gutter_slice(
                    t,
                    idx,
                    s.current_va,
                    prep.lane_count,
                    lane_stride,
                    &prep.arcs,
                ));
            }

            // 2. Uniform-width Address column (zero shift across 2^32 boundary)
            let addr_col = if is_patched {
                t.status_warn
            } else if *is_target {
                t.syn_label
            } else {
                t.syn_address
            };
            row_div = row_div.child(
                div()
                    .w(px(addr_w))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .text_color(c(addr_col))
                    .child(format_compact_va(va)),
            );

            // 3. Optional raw bytes
            if show_bytes {
                let max_bytes = if prep.is_fixed_4_arch { 4 } else { 7 };
                let mut bytes_str = String::with_capacity(max_bytes * 3 + 2);
                for (bi, b) in insn.bytes.iter().take(max_bytes).enumerate() {
                    if bi > 0 {
                        bytes_str.push(' ');
                    }
                    bytes_str.push_str(&format!("{b:02X}"));
                }
                if insn.bytes.len() > max_bytes {
                    bytes_str.push_str("..");
                }
                row_div = row_div.child(
                    div()
                        .w(px(bytes_w))
                        .flex_shrink_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_size(px(10.0))
                        .text_color(if is_patched {
                            c(t.status_warn)
                        } else {
                            c(t.syn_bytes)
                        })
                        .child(bytes_str),
                );
            }

            // 4. Optional Stack Delta column
            if show_delta {
                let delta_str = match prep.stack_deltas.get(idx).copied().flatten() {
                    Some(0) => " 000".to_string(),
                    Some(d) if d < 0 => format!("-{:03x}", d.unsigned_abs()),
                    Some(d) => format!("+{d:03x}"),
                    None => String::new(),
                };
                row_div = row_div.child(
                    div()
                        .w(px(36.0))
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child(delta_str),
                );
            }

            // 5. Mnemonic column (sized for AVX/SIMD + clean ellipsis)
            row_div = row_div.child(
                div()
                    .w(px(mnem_w))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .text_color(c(mnem_col))
                    .child(insn.mnemonic.clone()),
            );

            // 6. Operands (clickable token highlight + row selection sync + bounded width when comment shown)
            row_div = row_div.child(render_operands_clean(
                t,
                idx,
                va,
                insn,
                target_va,
                target_display.as_ref(),
                selected_tok,
                in_split,
                render_comment,
                entity,
            ));

            // 7. Inline comment / string / XREF annotation
            if render_comment && let Some(cmt) = comment_text {
                if let Some(xva) = xref_modal_va {
                    let e_x = entity.clone();
                    row_div = row_div.child(
                        div()
                            .id(("dis-xref-cmt", idx))
                            .flex_1()
                            .min_w(px(48.0))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_size(px(10.0))
                            .text_color(c(comment_col))
                            .cursor_pointer()
                            .hover(|st| st.text_color(c(t.accent)))
                            .on_mouse_down(MouseButton::Left, move |_ev, window, cx| {
                                cx.stop_propagation();
                                e_x.update(cx, |this, cx| {
                                    this.open_modal(ActiveModal::Xrefs(xva), window, cx);
                                });
                            })
                            .child(format!("; {cmt}")),
                    );
                } else {
                    row_div = row_div.child(
                        div()
                            .flex_1()
                            .min_w(px(48.0))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_size(px(10.0))
                            .text_color(c(comment_col))
                            .child(format!("; {cmt}")),
                    );
                }
            }

            row_div.into_any_element()
        }
    }
}

fn render_flow_gutter_slice(
    t: &ThemePalette,
    row_idx: usize,
    current_va: u64,
    lane_count: usize,
    lane_stride: f32,
    arcs: &[JumpArc],
) -> gpui::Div {
    let gutter_w = (lane_count as f32) * lane_stride + 8.0;
    let mid_y = VIEW_ROW_H_PX * 0.5;
    let mut gutter = div()
        .relative()
        .w(px(gutter_w))
        .h_full()
        .flex_shrink_0()
        .overflow_hidden();

    let mut arrow_col: Option<gpui::Rgba> = None;

    for arc in arcs {
        if row_idx < arc.min_row || row_idx > arc.max_row {
            continue;
        }
        let active = arc.from_va == current_va || arc.to_va == current_va;
        let base_col = if arc.is_back {
            t.accent_warm
        } else if arc.is_cond {
            t.edge_true
        } else {
            t.edge_uncond
        };
        let col = if active { c(base_col) } else { ca(base_col, 0x6E) };
        let thick = if active { 1.8 } else { 1.1 };
        let lane_x = (gutter_w - 7.5 - (arc.lane as f32) * lane_stride).max(1.0);

        if row_idx == arc.from_row {
            let stub_w = (gutter_w - 2.0 - lane_x).max(2.0);
            gutter = gutter.child(
                div()
                    .absolute()
                    .left(px(lane_x))
                    .top(px(mid_y - thick * 0.5))
                    .w(px(stub_w))
                    .h(px(thick))
                    .bg(col),
            );
            let (vtop, vh) = if arc.to_row > arc.from_row {
                (mid_y, VIEW_ROW_H_PX - mid_y)
            } else {
                (0.0, mid_y + thick * 0.5)
            };
            gutter = gutter.child(
                div()
                    .absolute()
                    .left(px(lane_x))
                    .top(px(vtop))
                    .w(px(thick))
                    .h(px(vh))
                    .bg(col),
            );
        } else if row_idx == arc.to_row {
            let stub_w = (gutter_w - 4.5 - lane_x).max(2.0);
            gutter = gutter.child(
                div()
                    .absolute()
                    .left(px(lane_x))
                    .top(px(mid_y - thick * 0.5))
                    .w(px(stub_w))
                    .h(px(thick))
                    .bg(col),
            );
            let (vtop, vh) = if arc.from_row < arc.to_row {
                (0.0, mid_y + thick * 0.5)
            } else {
                (mid_y, VIEW_ROW_H_PX - mid_y)
            };
            gutter = gutter.child(
                div()
                    .absolute()
                    .left(px(lane_x))
                    .top(px(vtop))
                    .w(px(thick))
                    .h(px(vh))
                    .bg(col),
            );
            if active || arrow_col.is_none() {
                arrow_col = Some(col);
            }
        } else {
            gutter = gutter.child(
                div()
                    .absolute()
                    .left(px(lane_x))
                    .top(px(0.0))
                    .w(px(thick))
                    .h(px(VIEW_ROW_H_PX))
                    .bg(col),
            );
        }
    }

    // Smooth anti-aliased vector arrowhead triangle via PathBuilder::fill()
    if let Some(tri_col) = arrow_col {
        gutter = gutter.child(
            div()
                .absolute()
                .right(px(1.0))
                .top(px(mid_y - 3.5))
                .w(px(5.0))
                .h(px(7.0))
                .child(
                    canvas(
                        |_bounds, _window, _cx| (),
                        move |bounds, _state, window, _cx| {
                            let x0: f32 = bounds.origin.x.into();
                            let y0: f32 = bounds.origin.y.into();
                            let w: f32 = bounds.size.width.into();
                            let h: f32 = bounds.size.height.into();
                            let mut pb = PathBuilder::fill();
                            pb.move_to(point(px(x0), px(y0 + 0.5)));
                            pb.line_to(point(px(x0 + w - 0.3), px(y0 + h * 0.5)));
                            pb.line_to(point(px(x0), px(y0 + h - 0.5)));
                            pb.close();
                            if let Ok(path) = pb.build() {
                                window.paint_path(path, tri_col);
                            }
                        },
                    )
                    .size_full(),
                ),
        );
    }

    gutter
}

#[allow(clippy::too_many_arguments)]
fn render_operands_clean(
    t: &ThemePalette,
    row_idx: usize,
    va: u64,
    insn: &Instruction,
    target_va: Option<u64>,
    target_display: Option<&(String, u32)>,
    selected_tok: Option<&str>,
    in_split: bool,
    has_comment: bool,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::Div {
    let mut container = if has_comment {
        let mut d = div()
            .min_w(px(if in_split { 110.0 } else { 144.0 }))
            .max_w(px(if in_split { 210.0 } else { 340.0 }))
            .overflow_hidden()
            .flex_shrink_0()
            .flex()
            .items_center()
            .whitespace_nowrap();
        if in_split {
            d = d.pr(px(4.0));
        } else {
            d = d.pr(px(8.0));
        }
        d
    } else {
        div()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .items_center()
            .whitespace_nowrap()
    };

    if let (Some(tv), Some((lbl, lbl_col))) = (target_va, target_display) {
        let ops = insn.operands.trim();
        let prefix = strip_branch_target_operand(ops, lbl, !insn.is_indirect);
        if let Some(pref) = prefix {
            if !pref.is_empty() {
                container = append_operand_tokens(
                    container,
                    t,
                    row_idx,
                    va,
                    pref,
                    selected_tok,
                    entity,
                );
            }
            let e_jump = entity.clone();
            let is_tok_hl = selected_tok.is_some_and(|st| st == lbl);
            let mut tgt_el = div()
                .id(("dis-tgt", row_idx))
                .px(px(2.0))
                .rounded(px(3.0))
                .text_color(c(*lbl_col))
                .cursor_pointer()
                .hover(|st| st.bg(ca(*lbl_col, 0x24)));
            if is_tok_hl {
                tgt_el = tgt_el.bg(c(t.bg_token_hl));
            }
            container = container.child(
                tgt_el
                    .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                        cx.stop_propagation();
                        e_jump.update(cx, |this, cx| {
                            this.jump_to_va(tv, true, cx);
                        });
                    })
                    .child(lbl.clone()),
            );
            return container;
        }
    }

    if !insn.operands.is_empty() {
        container = append_operand_tokens(
            container,
            t,
            row_idx,
            va,
            &insn.operands,
            selected_tok,
            entity,
        );
    }

    if let (Some(tv), Some((lbl, lbl_col))) = (target_va, target_display)
        && !insn.operands.contains(lbl.as_str())
    {
        let e_jump = entity.clone();
        container = container.child(
            div()
                .id(("dis-tgt-fb", row_idx))
                .ml(px(6.0))
                .px(px(3.0))
                .rounded(px(3.0))
                .text_size(px(10.5))
                .text_color(c(*lbl_col))
                .cursor_pointer()
                .hover(|st| st.bg(ca(*lbl_col, 0x24)))
                .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                    cx.stop_propagation();
                    e_jump.update(cx, |this, cx| {
                        this.jump_to_va(tv, true, cx);
                    });
                })
                .child(format!("=> {lbl}")),
        );
    }

    container
}

/// If the operand string ends with a bare branch target (`$+0x2c`, `$-0x8`, `0x10060F85`, `#0x...`)
/// or an already-resolved direct symbol name (e.g. `._ZdlPv`, `malloc`, `sub_1234`),
/// return the prefix before that target (e.g. `""` for `bl ._ZdlPv`, `"w8, "` for `cbz w8, $+0xac`).
pub(crate) fn strip_branch_target_operand<'a>(
    ops: &'a str,
    resolved_lbl: &str,
    is_direct: bool,
) -> Option<&'a str> {
    if ops.is_empty() {
        return Some("");
    }
    if let Some(comma) = ops.rfind(',') {
        let after = &ops[comma + 1..];
        let tail = after.trim();
        if looks_like_raw_branch_target(tail)
            || tail == resolved_lbl
            || (is_direct && looks_like_symbol_target(tail))
        {
            let leading_ws = after.len() - after.trim_start().len();
            return Some(&ops[..comma + 1 + leading_ws]);
        }
        None
    } else if looks_like_raw_branch_target(ops)
        || ops == resolved_lbl
        || (is_direct && looks_like_symbol_target(ops))
    {
        Some("")
    } else {
        None
    }
}

fn looks_like_symbol_target(tok: &str) -> bool {
    let s = tok.trim();
    if s.is_empty() || s.contains('[') || s.contains(' ') {
        return false;
    }
    !is_register_name(&s.to_ascii_lowercase())
}

fn looks_like_raw_branch_target(tok: &str) -> bool {
    let mut s = tok.trim();
    for prefix in ["short ", "near ptr ", "near ", "far ptr ", "far "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }
    if s.starts_with("$+") || s.starts_with("$-") || s.starts_with("#0x") || s.starts_with("0x") {
        return true;
    }
    if s.starts_with("loc_") || s.starts_with("sub_") {
        return true;
    }
    let stripped = s.trim_end_matches(['h', 'H']);
    !stripped.is_empty() && stripped.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_redundant_va_comment(cmt: &str, target_va: Option<u64>) -> bool {
    let Some(tv) = target_va else {
        return false;
    };
    let trimmed = cmt.trim().to_ascii_lowercase();
    let hex_pref = format!("0x{tv:x}");
    let hex_bare = format!("{tv:x}");
    trimmed == hex_pref || trimmed == hex_bare
}

fn append_operand_tokens(
    mut container: gpui::Div,
    t: &ThemePalette,
    row_idx: usize,
    va: u64,
    ops: &str,
    selected_tok: Option<&str>,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::Div {
    let bytes = ops.as_bytes();
    let mut i = 0usize;
    let mut tok_idx = 0usize;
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
            let col = classify_operand_token(t, tok);
            let hl_key = tok.trim_start_matches('#');
            let is_hl = selected_tok.is_some_and(|st| st.eq_ignore_ascii_case(hl_key));
            let tok_owned = hl_key.to_string();
            let e_tok = entity.clone();
            let id_num = (row_idx << 8) | (tok_idx & 0xFF);
            tok_idx += 1;

            // Zero conditional horizontal padding so highlighting never jitters trailing tokens
            let mut el = div()
                .id(("dis-op", id_num))
                .text_color(c(col))
                .rounded(px(2.0))
                .cursor_pointer()
                .hover(|st| st.bg(ca(t.accent, 0x18)));
            if is_hl {
                el = el.bg(c(t.bg_token_hl));
            }
            container = container.child(
                el.on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                    cx.stop_propagation();
                    let next = tok_owned.clone();
                    e_tok.update(cx, |this, cx| {
                        if this
                            .state
                            .selected_token
                            .as_deref()
                            .is_some_and(|cur| cur.eq_ignore_ascii_case(&next))
                        {
                            this.state.selected_token = None;
                        } else {
                            this.state.selected_token = Some(next);
                        }
                        this.select_disasm_va(va, cx);
                    });
                })
                .child(tok.to_string()),
            );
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
                    .text_color(c(t.syn_punct))
                    .child(sep.to_string()),
            );
        }
    }
    container
}

pub(crate) fn classify_operand_token(t: &ThemePalette, tok: &str) -> u32 {
    if tok.starts_with('#')
        || tok.starts_with("0x")
        || tok.starts_with("0X")
        || tok.chars().all(|c| c.is_ascii_digit())
    {
        return t.syn_immediate;
    }
    if let Some(hex) = tok.strip_suffix('h').or_else(|| tok.strip_suffix('H'))
        && !hex.is_empty()
        && hex.as_bytes()[0].is_ascii_digit()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return t.syn_immediate;
    }
    let lower = tok.to_ascii_lowercase();
    if is_register_name(&lower) {
        return t.syn_register;
    }
    if matches!(
        lower.as_str(),
        "byte"
            | "word"
            | "dword"
            | "qword"
            | "xmmword"
            | "ymmword"
            | "zmmword"
            | "ptr"
            | "lsl"
            | "lsr"
            | "asr"
            | "ror"
            | "uxtw"
            | "sxtw"
            | "sxtx"
            | "uxtb"
            | "sxtb"
            | "uxth"
            | "sxth"
    ) {
        return t.syn_type;
    }
    t.text_primary
}

fn parse_reg_index(rest: &str, max_inclusive: u32) -> bool {
    if rest.is_empty() || rest.len() > 2 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if rest.len() > 1 && rest.starts_with('0') {
        return false;
    }
    rest.parse::<u32>().is_ok_and(|n| n <= max_inclusive)
}

pub(crate) fn is_register_name(s: &str) -> bool {
    if matches!(
        s,
        // ARM / AArch64 special
        "sp" | "wsp"
            | "lr"
            | "pc"
            | "fp"
            | "xzr"
            | "wzr"
            | "ip"
            | "sl"
            | "sb"
            | "cpsr"
            | "spsr"
            | "nzcv"
            // x86 / x64 GPRs (64, 32, 16, 8-bit)
            | "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "rip"
            | "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip"
            | "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp"
            | "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh"
            | "sil" | "dil" | "bpl" | "spl"
            // x86 segment & flags
            | "cs" | "ds" | "es" | "fs" | "gs" | "ss" | "rflags" | "eflags"
    ) {
        return true;
    }
    // x86 SIMD / FPU / Control / Debug / AVX-512 opmask registers with strict ISA bounds
    for (prefix, max_idx) in [
        ("xmm", 31),
        ("ymm", 31),
        ("zmm", 31),
        ("mm", 7),
        ("st", 7),
        ("cr", 15),
        ("dr", 7),
        ("k", 7),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return parse_reg_index(rest, max_idx);
        }
    }
    // AArch64 general purpose registers x0..=x30, w0..=w30
    if let Some(rest) = s.strip_prefix('x').or_else(|| s.strip_prefix('w')) {
        return parse_reg_index(rest, 30);
    }
    // AArch64 / NEON scalar & vector FP/SIMD registers v/d/s/q/h/b 0..=31
    if let Some(rest) = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('d'))
        .or_else(|| s.strip_prefix('s'))
        .or_else(|| s.strip_prefix('q'))
        .or_else(|| s.strip_prefix('h'))
        .or_else(|| s.strip_prefix('b'))
    {
        return parse_reg_index(rest, 31);
    }
    // ARM32 r0..=r15 and x64 r8..=r15 with optional d/w/b sub-register suffix
    if let Some(rest) = s.strip_prefix('r') {
        if let Some(num) = rest
            .strip_suffix('d')
            .or_else(|| rest.strip_suffix('w'))
            .or_else(|| rest.strip_suffix('b'))
        {
            if !num.is_empty()
                && num.len() <= 2
                && num.bytes().all(|b| b.is_ascii_digit())
                && !(num.len() > 1 && num.starts_with('0'))
                && let Ok(n) = num.parse::<u32>()
            {
                return (8..=15).contains(&n);
            }
            return false;
        }
        return parse_reg_index(rest, 15);
    }
    false
}

fn escape_inline_str(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars + 4));
    let mut n = 0usize;
    for ch in s.chars() {
        if n >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('.'),
            c => out.push(c),
        }
        n += 1;
    }
    out
}
