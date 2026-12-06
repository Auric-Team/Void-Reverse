use std::ops::Range;
use std::sync::Arc;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled, Window, div, px,
    uniform_list,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ui::state::{ActiveModal, DisasmRow, ViewMode, WorkspaceState};
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{Architecture, InsnKind, Instruction, XrefKind};

const MAX_FLOW_LANES: usize = 6;
const LANE_STRIDE_PX: f32 = 8.0;
const ROW_H_PX: f32 = 21.0;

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
    lane_count: usize,
    va_to_row: FxHashMap<u64, usize>,
    stack_deltas: Vec<Option<i64>>,
    patched_vas: FxHashSet<u64>,
    is_fixed_4_arch: bool,
}

fn prepare_disasm_metadata(s: &WorkspaceState, max_lanes: usize) -> DisasmPrep {
    let rows = &s.disasm_rows;
    let mut va_to_row: FxHashMap<u64, usize> = FxHashMap::default();
    va_to_row.reserve(rows.len());
    for (idx, row) in rows.iter().enumerate() {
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

    // Shorter arcs sit on inner lanes closest to the address column (capped for huge functions)
    raw_arcs.sort_by_key(|a| (a.max_row - a.min_row, a.min_row));
    raw_arcs.truncate(512);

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
        }
    }

    let lane_count = max_used_lane.map_or(0, |m| m + 1);

    // Cumulative stack pointer delta estimation per row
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
                    estimate_insn_sp_delta(insn)
                };
                cur_sp = cur_sp.saturating_add(delta);
                stack_deltas.push(Some(cur_sp));
            }
        }
    }

    // Track instructions overlapping any byte patch
    let mut patched_vas = FxHashSet::default();
    if !s.annotations.patches.is_empty() {
        for row in rows {
            if let DisasmRow::Insn { va, insn, .. } = row {
                let end = va.saturating_add(insn.bytes.len().max(1) as u64);
                for p in &s.annotations.patches {
                    let p_end = p.va.saturating_add(p.patched.len() as u64);
                    if *va < p_end && p.va < end {
                        patched_vas.insert(*va);
                        break;
                    }
                }
            }
        }
    }

    let is_fixed_4_arch = s.analysis.as_ref().is_some_and(|a| {
        matches!(
            a.image.arch,
            Architecture::AArch64 | Architecture::Arm32
        )
    });

    DisasmPrep {
        arcs,
        lane_count,
        va_to_row,
        stack_deltas,
        patched_vas,
        is_fixed_4_arch,
    }
}

fn estimate_insn_sp_delta(insn: &Instruction) -> i64 {
    let m = insn.mnemonic.to_ascii_lowercase();
    let op = insn.operands.to_ascii_lowercase();
    match m.as_str() {
        "push" => -8,
        "pop" => 8,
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
    let t = tok.trim();
    if let Some(hex) = t.strip_prefix("-0x") {
        i64::from_str_radix(hex, 16).ok().map(|v| -v)
    } else if let Some(hex) = t.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

pub fn render_disasm_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let row_count = ws.state.disasm_rows.len();
    if row_count == 0 {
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
                "Select a function to inspect disassembly"
            } else {
                "Open a binary to begin disassembly"
            })
            .into_any_element();
    }

    let scroll = ws.state.disasm_scroll.clone();
    let entity = cx.entity().clone();
    let win_w: f32 = window.viewport_size().width.into();
    let in_split = matches!(ws.state.view_mode, ViewMode::Split);
    let hide_bytes_compact = in_split && win_w < 1440.0;
    let show_bytes = ws.state.show_bytes_in_disasm && !hide_bytes_compact;
    let show_delta = ws.state.show_stack_delta;
    let sync_on = ws.state.sync_views;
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

    let prep = Arc::new(prepare_disasm_metadata(
        &ws.state,
        if in_split { 3 } else { MAX_FLOW_LANES },
    ));
    let prep_list = prep.clone();

    let mut header_right = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(px(3.0));

    if let Some(tok) = selected_tok {
        header_right = header_right.child(
            div()
                .id("disasm-clear-tok")
                .px(px(4.0))
                .py(px(1.0))
                .rounded(px(2.0))
                .bg(c(t.bg_token_hl))
                .border_1()
                .border_color(c(t.border_active))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.0))
                .text_color(c(t.text_primary))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _ev, _w, cx| {
                        this.state.selected_token = None;
                        cx.notify();
                    }),
                )
                .child(format!("{tok} x")),
        );
    }

    header_right = header_right
        .child(pane_toggle_btn(
            t,
            "disasm-toggle-bytes",
            if in_split { "Hex" } else { "Bytes" },
            show_bytes,
            cx.listener(|this, _ev, _w, cx| {
                this.state.show_bytes_in_disasm = !this.state.show_bytes_in_disasm;
                cx.notify();
            }),
        ))
        .child(pane_toggle_btn(
            t,
            "disasm-toggle-delta",
            "SP",
            show_delta,
            cx.listener(|this, _ev, _w, cx| {
                this.state.show_stack_delta = !this.state.show_stack_delta;
                cx.notify();
            }),
        ))
        .child(pane_toggle_btn(
            t,
            "disasm-toggle-sync",
            "Sync",
            sync_on,
            cx.listener(|this, _ev, _w, cx| {
                this.state.sync_views = !this.state.sync_views;
                cx.notify();
            }),
        ));

    let mut func_title = div()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .text_ellipsis()
        .whitespace_nowrap()
        .font_family(theme::FONT_MONO)
        .text_size(px(10.5))
        .text_color(c(t.accent));
    if in_split {
        func_title = func_title.max_w(px(150.0));
    }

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
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_muted))
                .child(if in_split { "ASM" } else { "DISASM" }),
        )
        .child(func_title.child(func_name));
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
        // Sleek 24px pane header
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
                .child(header_left)
                .child(header_right),
        )
        // Virtualized instruction list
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
            let va_hdr = if va > 0xFFFF_FFFF {
                format!("{va:x}")
            } else {
                format!("{va:08x}")
            };
            let mut proc_name_el = div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .text_color(c(t.syn_symbol));
            if in_split {
                proc_name_el = proc_name_el.max_w(px(148.0));
            }
            let mut left = div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .min_w_0()
                .flex_1()
                .overflow_hidden()
                .child(
                    div()
                        .flex_shrink_0()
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
                .child(proc_name_el.child(name.clone()));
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
            div()
                .id(("dis-hdr", idx))
                .h(px(23.0))
                .w_full()
                .px(px(6.0))
                .bg(c(t.bg_panel))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .overflow_hidden()
                .font_family(theme::FONT_MONO)
                .text_size(px(if in_split { 10.5 } else { 11.0 }))
                .child(left)
                .child(
                    div()
                        .flex_shrink_0()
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
                                .px(px(3.0))
                                .rounded(px(2.0))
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

            let entity_row = entity.clone();
            let selected_tok = s.selected_token.as_deref();

            let mut row_div = div()
                .id(("dis-row", idx))
                .h(px(ROW_H_PX))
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
                });

            // 1. Inline IDA/x64dbg branch-flow arrow gutter (compact in Split mode)
            if prep.lane_count > 0 {
                row_div = row_div.child(render_flow_gutter_slice(
                    t,
                    idx,
                    s.current_va,
                    prep.lane_count,
                    if in_split { 5.5 } else { LANE_STRIDE_PX },
                    &prep.arcs,
                ));
            }

            // 2. Address column (+ target marker / patch indicator)
            let addr_col = if is_patched {
                t.status_warn
            } else if *is_target {
                t.syn_label
            } else {
                t.syn_address
            };
            let va_str = if va > 0xFFFF_FFFF {
                format!("{va:x}")
            } else {
                format!("{va:08x}")
            };
            let addr_w = if va > 0xFFFF_FFFF {
                if in_split { 72.0 } else { 86.0 }
            } else if in_split {
                56.0
            } else {
                68.0
            };
            row_div = row_div.child(
                div()
                    .w(px(addr_w))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(c(addr_col))
                    .child(va_str),
            );

            // 3. Optional raw bytes (no 4-byte truncation on x86/x64!)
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
                let bytes_w = if prep.is_fixed_4_arch { 82.0 } else { 136.0 };
                row_div = row_div.child(
                    div()
                        .w(px(bytes_w))
                        .flex_shrink_0()
                        .overflow_hidden()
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

            // 5. Mnemonic column
            row_div = row_div.child(
                div()
                    .w(px(if in_split { 44.0 } else { 60.0 }))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(c(mnem_col))
                    .child(insn.mnemonic.clone()),
            );

            // 6. Operands (clean inline branch target link, clickable token highlight, zero premature clipping!)
            row_div = row_div.child(render_operands_clean(
                t,
                idx,
                insn,
                target_va,
                target_display.as_ref(),
                selected_tok,
                in_split,
                comment_text.is_some(),
                entity,
            ));

            // 7. Inline comment / string / XREF annotation (in full Disasm, or when user comment exists in Split)
            if let Some(cmt) = comment_text {
                if !in_split || s.annotations.comments.contains_key(&va) {
                    if let Some(xva) = xref_modal_va {
                        let e_x = entity.clone();
                        row_div = row_div.child(
                            div()
                                .id(("dis-xref-cmt", idx))
                                .flex_1()
                                .min_w_0()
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
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_size(px(10.0))
                                .text_color(c(comment_col))
                                .child(format!("; {cmt}")),
                        );
                    }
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
    let mid_y = ROW_H_PX * 0.5;
    let mut gutter = div()
        .relative()
        .w(px(gutter_w))
        .h_full()
        .flex_shrink_0()
        .overflow_hidden();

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
        let thick = if active { 2.0 } else { 1.2 };
        let lane_x = (gutter_w - 7.5 - (arc.lane as f32) * lane_stride).max(1.0);

        if row_idx == arc.from_row {
            // Horizontal exit stub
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
            // Vertical half toward destination
            let (vtop, vh) = if arc.to_row > arc.from_row {
                (mid_y, ROW_H_PX - mid_y)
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
            // Horizontal entry stub
            let stub_w = (gutter_w - 4.0 - lane_x).max(2.0);
            gutter = gutter.child(
                div()
                    .absolute()
                    .left(px(lane_x))
                    .top(px(mid_y - thick * 0.5))
                    .w(px(stub_w))
                    .h(px(thick))
                    .bg(col),
            );
            // Vertical half from source
            let (vtop, vh) = if arc.from_row < arc.to_row {
                (0.0, mid_y + thick * 0.5)
            } else {
                (mid_y, ROW_H_PX - mid_y)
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
            // Crisp pixel-aligned right-pointing arrowhead chevron
            gutter = gutter
                .child(
                    div()
                        .absolute()
                        .left(px(gutter_w - 5.5))
                        .top(px(mid_y - 2.5))
                        .w(px(1.5))
                        .h(px(5.0))
                        .bg(col),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(gutter_w - 4.0))
                        .top(px(mid_y - 1.5))
                        .w(px(1.5))
                        .h(px(3.0))
                        .bg(col),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(gutter_w - 2.5))
                        .top(px(mid_y - 0.5))
                        .w(px(1.5))
                        .h(px(1.0))
                        .bg(col),
                );
        } else {
            // Vertical pass-through rail
            gutter = gutter.child(
                div()
                    .absolute()
                    .left(px(lane_x))
                    .top(px(0.0))
                    .w(px(thick))
                    .h(px(ROW_H_PX))
                    .bg(col),
            );
        }
    }

    gutter
}

#[allow(clippy::too_many_arguments)]
fn render_operands_clean(
    t: &ThemePalette,
    row_idx: usize,
    insn: &Instruction,
    target_va: Option<u64>,
    target_display: Option<&(String, u32)>,
    selected_tok: Option<&str>,
    in_split: bool,
    has_comment: bool,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::Div {
    let mut container = if in_split {
        div()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .items_center()
            .whitespace_nowrap()
    } else if has_comment {
        div()
            .min_w(px(136.0))
            .flex_shrink_0()
            .flex()
            .items_center()
            .whitespace_nowrap()
    } else {
        div()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .items_center()
            .whitespace_nowrap()
    };

    // If instruction is a direct branch/call with a resolved target, replace redundant
    // raw relative offset (`$+0x2c` / `0x10060F85`) OR an already-resolved symbol operand
    // directly with a single crisp clickable symbol link (never duplicate via `=> target`!).
    if let (Some(tv), Some((lbl, lbl_col))) = (target_va, target_display) {
        let ops = insn.operands.trim();
        let prefix = strip_branch_target_operand(ops, lbl, !insn.is_indirect);
        if let Some(pref) = prefix {
            if !pref.is_empty() {
                container = append_operand_tokens(
                    container,
                    t,
                    row_idx,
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
                .rounded(px(2.0))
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
            &insn.operands,
            selected_tok,
            entity,
        );
    }

    // Fallback subtle link ONLY for indirect/non-standard branch targets whose operand doesn't already contain the symbol
    if let (Some(tv), Some((lbl, lbl_col))) = (target_va, target_display)
        && !insn.operands.contains(lbl.as_str())
    {
        let e_jump = entity.clone();
        container = container.child(
            div()
                .id(("dis-tgt-fb", row_idx))
                .ml(px(6.0))
                .px(px(3.0))
                .rounded(px(2.0))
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
fn strip_branch_target_operand<'a>(ops: &'a str, resolved_lbl: &str, is_direct: bool) -> Option<&'a str> {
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
    // Pure hex/decimal address (e.g. "001db420h" or "10060F85")
    let stripped = s.trim_end_matches('h');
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

            let mut el = div()
                .id(("dis-op", id_num))
                .text_color(c(col))
                .rounded(px(2.0))
                .cursor_pointer();
            if is_hl {
                el = el.bg(c(t.bg_token_hl)).px(px(1.0));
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
                        cx.notify();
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
    let lower = tok.to_ascii_lowercase();
    if is_register_name(&lower) {
        return t.syn_register;
    }
    if matches!(
        lower.as_str(),
        "byte" | "word" | "dword" | "qword" | "xmmword" | "ymmword" | "zmmword" | "ptr" | "lsl"
            | "lsr" | "asr" | "ror" | "uxtw" | "sxtw" | "sxtx" | "uxtb" | "sxtb" | "uxth" | "sxth"
    ) {
        return t.syn_type;
    }
    t.text_primary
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
    // x86 SIMD / FPU / Control / Debug registers
    for prefix in ["xmm", "ymm", "zmm", "mm", "st", "cr", "dr", "k"] {
        if let Some(rest) = s.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.len() <= 2
            && rest.chars().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    // ARM64 / ARM32 / x64 r8-r15
    if let Some(rest) = s
        .strip_prefix('x')
        .or_else(|| s.strip_prefix('w'))
        .or_else(|| s.strip_prefix('v'))
        .or_else(|| s.strip_prefix('d'))
        .or_else(|| s.strip_prefix('s'))
        .or_else(|| s.strip_prefix('q'))
        .or_else(|| s.strip_prefix('h'))
        .or_else(|| s.strip_prefix('b'))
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

fn pane_toggle_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px(px(5.0))
        .py(px(1.0))
        .rounded(px(2.0))
        .border_1()
        .border_color(if active { c(t.border_active) } else { c(t.border) })
        .bg(if active {
            c(t.accent_dim)
        } else {
            c(t.bg_panel)
        })
        .font_family(theme::FONT_MONO)
        .text_size(px(9.5))
        .text_color(if active {
            c(t.text_primary)
        } else {
            c(t.text_muted)
        })
        .cursor_pointer()
        .hover(|st| st.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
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
