use std::sync::atomic::{AtomicBool, Ordering};

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px,
};

use crate::ui::state::{ActiveModal, ViewMode, WorkspaceState};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::XrefKind;

static STACK_EXPANDED: AtomicBool = AtomicBool::new(true);
static XREFS_TO_EXPANDED: AtomicBool = AtomicBool::new(true);
static XREFS_FROM_EXPANDED: AtomicBool = AtomicBool::new(true);
static DATA_EXPANDED: AtomicBool = AtomicBool::new(true);
static DATA_HEX_EXPANDED: AtomicBool = AtomicBool::new(false);

pub fn render_inspector(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let s = &ws.state;
    let va = s.current_va;
    let vw: f32 = window.viewport_size().width.into();
    let max_w = if vw > 120.0 {
        (vw * 0.34).clamp(220.0, 520.0)
    } else {
        520.0
    };
    let width = s.inspector_width.clamp(220.0, max_w);
    let inner_w = (width - 20.0).max(160.0);

    let mut panel = div()
        .w(px(width))
        .flex_shrink_0()
        .h_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(c(t.bg_panel))
        .overflow_hidden();

    // Top panel header bar (aligned with Sidebar & Editor tab strips)
    panel = panel.child(
        div()
            .h(px(28.0))
            .flex_shrink_0()
            .w_full()
            .px(px(10.0))
            .bg(c(t.bg_surface))
            .border_b_1()
            .border_color(c(t.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(6.0))
            .child(
                div()
                    .font_family(theme::FONT_UI)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(10.5))
                    .text_color(c(t.text_secondary))
                    .child("Inspector"),
            )
            .when(s.analysis.is_some(), |d| {
                d.child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.accent))
                        .whitespace_nowrap()
                        .child(theme::format_va(va, true)),
                )
            }),
    );

    let Some(analysis) = &s.analysis else {
        return panel.child(
            div()
                .flex_1()
                .min_h_0()
                .px(px(20.0))
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(5.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(11.5))
                        .text_color(c(t.text_secondary))
                        .child("No binary loaded"),
                )
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .text_center()
                        .child("Open a binary to inspect symbols, cross-references, and live bytes."),
                ),
        );
    };

    let func = s.selected_func_va.and_then(|fv| analysis.function_at(fv));
    let is_bookmarked = s.annotations.bookmarks.contains(&va);
    let comment = s.annotations.comments.get(&va).cloned();
    let cc_label = s.calling_convention_label();
    let proto_str = func.map(|f| s.function_prototype(f.va));
    let (frame_size, stack_slots) = func
        .map(|f| s.estimate_stack_frame(f.va))
        .unwrap_or((0, Vec::new()));
    let little_endian = analysis.image.little_endian;
    let is_hex_view = s.view_mode == ViewMode::Hex;

    // Function / Data Summary + Action Toolbar
    panel = panel.child(
        div()
            .flex_shrink_0()
            .px(px(10.0))
            .py(px(8.0))
            .border_b_1()
            .border_color(c(t.border))
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(if let Some(f) = func {
                let raw_name = s.display_func_name(f).to_string();
                let cc_badge_w = (cc_label.chars().count() as f32 * 5.6 + 16.0).min(88.0);
                let name_chars = (((inner_w - cc_badge_w - 6.0).max(48.0)) / 7.1) as usize;
                let display_name = theme::truncate_ellipsis(&raw_name, name_chars.max(8));

                let proto_raw = proto_str.unwrap_or_default();
                let proto_chars = (((inner_w - 14.0).max(60.0)) / 6.0) as usize;
                let display_proto = theme::truncate_ellipsis(&proto_raw, proto_chars.max(12));

                let lib_tag = f.library_match.as_ref().map(|lib| {
                    let lib_chars = (((inner_w - 46.0).max(48.0)) / 5.7) as usize;
                    theme::truncate_ellipsis(lib, lib_chars.max(8))
                });

                let raw_mangled = f
                    .demangled_name
                    .as_ref()
                    .filter(|d| d.as_str() != f.name.as_str())
                    .map(|_| {
                        let m_chars = ((inner_w.max(60.0)) / 5.4) as usize;
                        theme::truncate_middle(&f.name, m_chars.max(12))
                    });

                div()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .font_family(theme::FONT_MONO)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_size(px(11.5))
                                    .text_color(c(t.text_primary))
                                    .child(display_name),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(5.0))
                                    .py(px(1.5))
                                    .rounded(px(theme::RADIUS_BADGE))
                                    .bg(c(t.bg_elevated))
                                    .border_1()
                                    .border_color(c(t.border))
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(8.5))
                                    .text_color(c(t.syn_type))
                                    .whitespace_nowrap()
                                    .child(cc_label),
                            ),
                    )
                    .when_some(raw_mangled, |d, raw| {
                        d.child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.0))
                                .text_color(c(t.text_muted))
                                .child(raw),
                        )
                    })
                    .when_some(lib_tag, |d, lib| {
                        d.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .min_w_0()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .px(px(4.0))
                                        .py(px(0.5))
                                        .rounded(px(theme::RADIUS_BADGE))
                                        .bg(ca(t.status_ok, 0x22))
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(8.0))
                                        .text_color(c(t.status_ok))
                                        .child("FLIRT"),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(9.5))
                                        .text_color(c(t.status_ok))
                                        .child(lib),
                                ),
                        )
                    })
                    .child(
                        div()
                            .px(px(7.0))
                            .py(px(4.5))
                            .rounded(px(theme::RADIUS_CONTROL))
                            .bg(c(t.bg_base))
                            .border_1()
                            .border_color(c(t.border_subtle))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .font_family(theme::FONT_MONO)
                            .text_size(px(10.0))
                            .text_color(c(t.syn_symbol))
                            .child(display_proto),
                    )
                    // 4-cell equal metric strip
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .bg(c(t.bg_surface))
                            .border_1()
                            .border_color(c(t.border_subtle))
                            .rounded(px(theme::RADIUS_CONTROL))
                            .child(metric_cell("Size", format_compact_size(f.size), true))
                            .child(metric_cell("Blocks", f.block_count.to_string(), true))
                            .child(metric_cell("CC", f.cyclomatic_complexity.to_string(), true))
                            .child(metric_cell("Insns", f.insn_count.to_string(), false)),
                    )
                    .into_any_element()
            } else {
                let sec_info = analysis.image.section_at_va(va).map(|sc| {
                    let rel = va.saturating_sub(sc.va);
                    (sc.name.clone(), rel)
                });
                let sec_chars = (((inner_w - 58.0).max(52.0)) / 6.2) as usize;
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .px(px(7.0))
                    .py(px(5.0))
                    .rounded(px(theme::RADIUS_CONTROL))
                    .bg(c(t.bg_base))
                    .border_1()
                    .border_color(c(t.border_subtle))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(theme::FONT_UI)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_size(px(9.5))
                                    .text_color(c(t.text_muted))
                                    .child("Data"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(10.5))
                                    .text_color(c(t.text_secondary))
                                    .child(match &sec_info {
                                        Some((name, _)) => {
                                            theme::truncate_ellipsis(name, sec_chars.max(8))
                                        }
                                        None => "unmapped".to_string(),
                                    }),
                            ),
                    )
                    .when_some(sec_info, |d, (_, rel)| {
                        d.child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.0))
                                .text_color(c(t.text_muted))
                                .whitespace_nowrap()
                                .child(format!("+0x{rel:X}")),
                        )
                    })
                    .into_any_element()
            })
            // Single-row flat action toolbar
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .child(action_chip(
                        "insp-rename",
                        "Name",
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            let target = this.state.selected_func_va.unwrap_or(this.state.current_va);
                            this.open_modal(ActiveModal::Rename(target), window, cx);
                        }),
                    ))
                    .child(action_chip(
                        "insp-type",
                        "Type",
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            let target = this.state.selected_func_va.unwrap_or(this.state.current_va);
                            this.open_modal(ActiveModal::Retype(target), window, cx);
                        }),
                    ))
                    .child(action_chip(
                        "insp-comment",
                        "Note",
                        comment.is_some(),
                        cx.listener(|this, _ev, window, cx| {
                            let target = this.state.current_va;
                            this.open_modal(ActiveModal::Comment(target), window, cx);
                        }),
                    ))
                    .child(action_chip(
                        "insp-bm",
                        if is_bookmarked { "Saved" } else { "Mark" },
                        is_bookmarked,
                        cx.listener(|this, _ev, _w, cx| {
                            this.toggle_bookmark(this.state.current_va, cx);
                        }),
                    ))
                    .child(action_chip(
                        "insp-sig",
                        "Sig",
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            let va = this.state.current_va;
                            this.open_sigmaker(va, window, cx);
                        }),
                    )),
            )
            .when_some(comment, |d, cmt| {
                let cmt_chars = (((inner_w - 16.0).max(60.0)) / 6.1) as usize;
                let cmt_line = theme::truncate_ellipsis(cmt.trim(), (cmt_chars * 2).max(20));
                d.child(
                    div()
                        .px(px(7.0))
                        .py(px(4.5))
                        .rounded(px(theme::RADIUS_CONTROL))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .overflow_hidden()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.syn_comment))
                        .child(format!("; {cmt_line}")),
                )
            }),
    );

    // XREFs TO current VA (fallback to enclosing function VA)
    let xrefs_to = analysis.xrefs_to.get(&va).cloned().unwrap_or_default();
    let func_xrefs_to = if xrefs_to.is_empty() {
        func.and_then(|f| analysis.xrefs_to.get(&f.va).cloned())
            .unwrap_or_default()
    } else {
        xrefs_to
    };

    // XREFs FROM current VA / function
    let mut xrefs_from = analysis.xrefs_from.get(&va).cloned().unwrap_or_default();
    if xrefs_from.is_empty()
        && let Some(f) = func
    {
        for &callee in f.callees.iter().take(24) {
            xrefs_from.push(void_reverse::core::types::XrefEntry {
                from_va: f.va,
                from_func_va: Some(f.va),
                to_va: callee,
                kind: XrefKind::Call,
                insn_text: s
                    .resolve_name_at_va(callee)
                    .unwrap_or_else(|| format!("sub_{callee:X}")),
            });
        }
        for &str_va in f.string_refs.iter().take(24) {
            let preview = s
                .string_at_va(str_va)
                .map(|st| format!("\"{}\"", theme::truncate_ellipsis(&st.value, 36)))
                .unwrap_or_else(|| theme::format_va(str_va, true));
            xrefs_from.push(void_reverse::core::types::XrefEntry {
                from_va: f.va,
                from_func_va: Some(f.va),
                to_va: str_va,
                kind: XrefKind::StringRef,
                insn_text: preview,
            });
        }
    }

    // Live Multi-Format Data Inspector bytes at current VA (applying patches)
    let data_bytes = read_effective_bytes(s, va, 16);

    panel = panel.child(
        div()
            .id("inspector-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .when(func.is_some() && (frame_size > 0 || !stack_slots.is_empty()), |d| {
                d.child(render_stack_frame_section(frame_size, &stack_slots, width, cx))
            })
            .child(xref_section(
                "XREFs To",
                &func_xrefs_to,
                true,
                va,
                width,
                s,
                cx,
            ))
            .child(xref_section(
                "XREFs From",
                &xrefs_from,
                false,
                va,
                width,
                s,
                cx,
            ))
            .child(render_data_decoder_section(
                va,
                &data_bytes,
                little_endian,
                is_hex_view,
                width,
                cx,
            )),
    );

    panel
}

fn format_compact_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 10_000 {
        format!("{:.1}K", bytes as f64 / 1024.0)
    } else {
        format!("{bytes}B")
    }
}

fn metric_cell(label: &'static str, val: String, border_r: bool) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex_1()
        .min_w_0()
        .py(px(4.5))
        .px(px(4.0))
        .when(border_r, |d| {
            d.border_r_1().border_color(c(t.border_subtle))
        })
        .flex()
        .flex_col()
        .items_center()
        .gap(px(1.0))
        .child(
            div()
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(8.5))
                .text_color(c(t.text_muted))
                .whitespace_nowrap()
                .child(label),
        )
        .child(
            div()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .text_color(c(t.text_primary))
                .child(val),
        )
}

fn render_stack_frame_section(
    frame_size: u64,
    slots: &[crate::ui::state::StackSlotView],
    panel_width: f32,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let expanded = STACK_EXPANDED.load(Ordering::Relaxed);
    let max_shown = 16usize;
    let remaining = slots.len().saturating_sub(max_shown);
    let inner_w = (panel_width - 20.0).max(160.0);

    div()
        .flex()
        .flex_col()
        .border_b_1()
        .border_color(c(t.border))
        .child(
            div()
                .id("insp-sec-stack")
                .h(px(24.0))
                .px(px(10.0))
                .bg(c(t.bg_surface))
                .when(expanded, |d| {
                    d.border_b_1().border_color(c(t.border_subtle))
                })
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .cursor_pointer()
                .hover(|st| st.bg(c(t.bg_hover)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|_this, _ev, _w, cx| {
                        STACK_EXPANDED.fetch_xor(true, Ordering::Relaxed);
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(theme::render_chevron_glyph(expanded, 9.0, t.text_muted))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(9.5))
                                .text_color(c(t.text_secondary))
                                .child("Stack Frame"),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .whitespace_nowrap()
                        .child(format!("0x{frame_size:X} B")),
                ),
        )
        .when(expanded, |d| {
            if slots.is_empty() {
                d.child(
                    div()
                        .px(px(10.0))
                        .py(px(6.0))
                        .font_family(theme::FONT_UI)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child("No recovered local variables"),
                )
            } else {
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .py(px(2.0))
                        .children(slots.iter().take(max_shown).enumerate().map(|(i, slot)| {
                            let off_str = if slot.offset < 0 {
                                format!("-0x{:X}", (-slot.offset) as u64)
                            } else {
                                format!("+0x{:X}", slot.offset as u64)
                            };
                            let ty_str = theme::truncate_ellipsis(&slot.ty, 14);
                            let ty_w = (ty_str.chars().count() as f32 * 6.0).min(86.0);
                            let name_chars = (((inner_w - 52.0 - ty_w - 14.0).max(40.0)) / 6.0) as usize;
                            let name_str = theme::truncate_ellipsis(&slot.name, name_chars.max(6));
                            div()
                                .h(px(20.0))
                                .px(px(10.0))
                                .bg(if i % 2 == 1 {
                                    c(t.bg_row_alt)
                                } else {
                                    c(t.bg_panel)
                                })
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .child(
                                    div()
                                        .w(px(52.0))
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .text_color(c(t.syn_address))
                                        .child(off_str),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .text_color(if slot.is_saved_reg {
                                            c(t.text_muted)
                                        } else {
                                            c(t.text_primary)
                                        })
                                        .child(name_str),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .text_color(c(t.syn_type))
                                        .child(ty_str),
                                )
                        }))
                        .when(remaining > 0, |col| {
                            col.child(
                                div()
                                    .px(px(10.0))
                                    .py(px(3.5))
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(9.5))
                                    .text_color(c(t.text_muted))
                                    .child(format!(
                                        "+{} more",
                                        theme::pluralize(remaining, "slot", "slots")
                                    )),
                            )
                        }),
                )
            }
        })
}

fn xref_section(
    title: &'static str,
    entries: &[void_reverse::core::types::XrefEntry],
    jump_to_from: bool,
    cur_va: u64,
    panel_width: f32,
    s: &WorkspaceState,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let expanded = if jump_to_from {
        XREFS_TO_EXPANDED.load(Ordering::Relaxed)
    } else {
        XREFS_FROM_EXPANDED.load(Ordering::Relaxed)
    };
    let total = entries.len();
    let max_shown = 48usize;
    let shown: Vec<_> = entries.iter().take(max_shown).cloned().collect();
    let max_va = shown
        .iter()
        .map(|x| if jump_to_from { x.from_va } else { x.to_va })
        .max()
        .unwrap_or(cur_va);
    let va_w = theme::va_col_width(max_va, false).clamp(62.0, 112.0);
    let inner_w = (panel_width - 20.0).max(160.0);
    let ctx_chars = (((inner_w - 32.0 - va_w - 12.0).max(36.0)) / 6.1) as usize;
    let can_popout = s.analysis.is_some();

    div()
        .flex()
        .flex_col()
        .border_b_1()
        .border_color(c(t.border))
        .child(
            div()
                .id(if jump_to_from {
                    "insp-sec-xref-to"
                } else {
                    "insp-sec-xref-from"
                })
                .h(px(24.0))
                .px(px(10.0))
                .bg(c(t.bg_surface))
                .when(expanded, |d| {
                    d.border_b_1().border_color(c(t.border_subtle))
                })
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .cursor_pointer()
                .hover(|st| st.bg(c(t.bg_hover)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |_this, _ev, _w, cx| {
                        if jump_to_from {
                            XREFS_TO_EXPANDED.fetch_xor(true, Ordering::Relaxed);
                        } else {
                            XREFS_FROM_EXPANDED.fetch_xor(true, Ordering::Relaxed);
                        }
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .min_w_0()
                        .child(theme::render_chevron_glyph(expanded, 9.0, t.text_muted))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(9.5))
                                .text_color(c(t.text_secondary))
                                .whitespace_nowrap()
                                .child(title),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .flex_shrink_0()
                        .child(
                            div()
                                .id(if jump_to_from {
                                    "insp-xref-pop-to"
                                } else {
                                    "insp-xref-pop-from"
                                })
                                .h(px(17.0))
                                .px(px(5.0))
                                .rounded(px(theme::RADIUS_CONTROL))
                                .flex()
                                .items_center()
                                .gap(px(3.0))
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::MEDIUM)
                                .text_size(px(9.0))
                                .text_color(if can_popout {
                                    c(t.accent)
                                } else {
                                    c(t.text_muted)
                                })
                                .when(can_popout, |btn| {
                                    btn.cursor_pointer()
                                        .hover(|st| {
                                            st.bg(ca(t.accent, 0x22))
                                                .text_color(c(t.text_primary))
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _ev, window, cx| {
                                                cx.stop_propagation();
                                                this.open_modal(
                                                    ActiveModal::Xrefs(cur_va),
                                                    window,
                                                    cx,
                                                );
                                            }),
                                        )
                                })
                                .when(!can_popout, |btn| btn.cursor_default())
                                .child("All")
                                .child(theme::render_popout_glyph(
                                    9.0,
                                    if can_popout { t.accent } else { t.text_muted },
                                )),
                        )
                        .child(
                            div()
                                .px(px(5.0))
                                .py(px(0.5))
                                .rounded(px(theme::RADIUS_BADGE))
                                .bg(c(t.bg_elevated))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.0))
                                .text_color(c(t.text_muted))
                                .child(format!("{total}")),
                        ),
                ),
        )
        .when(expanded, |d| {
            if shown.is_empty() {
                d.child(
                    div()
                        .px(px(10.0))
                        .py(px(6.5))
                        .font_family(theme::FONT_UI)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(if jump_to_from {
                            "No incoming references"
                        } else {
                            "No outgoing references"
                        }),
                )
            } else {
                let remaining = total.saturating_sub(shown.len());
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .children(shown.into_iter().enumerate().map(|(i, x)| {
                            let target = if jump_to_from { x.from_va } else { x.to_va };
                            let kind_label = match x.kind {
                                XrefKind::Call => "CALL",
                                XrefKind::Jump => "JMP",
                                XrefKind::CondJump => "JCC",
                                XrefKind::DataRead => "READ",
                                XrefKind::DataWrite => "WRIT",
                                XrefKind::AddressLoad => "LEA",
                                XrefKind::StringRef => "STR",
                            };
                            let kind_col = match x.kind {
                                XrefKind::Call => t.syn_symbol,
                                XrefKind::Jump | XrefKind::CondJump => t.syn_ctrl,
                                XrefKind::StringRef => t.syn_string,
                                _ => t.syn_load_store,
                            };
                            let raw_ctx = if jump_to_from {
                                x.from_func_va
                                    .and_then(|fv| s.resolve_name_at_va(fv))
                                    .unwrap_or_else(|| x.insn_text.clone())
                            } else {
                                x.insn_text.clone()
                            };
                            let ctx_name = theme::truncate_ellipsis(&raw_ctx, ctx_chars.max(6));
                            div()
                                .id(("xref-row", if jump_to_from { i } else { i + 10000 }))
                                .h(px(21.0))
                                .w_full()
                                .px(px(10.0))
                                .bg(if i % 2 == 1 {
                                    c(t.bg_row_alt)
                                } else {
                                    c(t.bg_panel)
                                })
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .overflow_hidden()
                                .cursor_pointer()
                                .hover(|st| st.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        this.jump_to_va(target, true, cx);
                                    }),
                                )
                                .child(
                                    div()
                                        .w(px(32.0))
                                        .py(px(0.5))
                                        .flex_shrink_0()
                                        .text_center()
                                        .rounded(px(theme::RADIUS_BADGE))
                                        .bg(ca(kind_col, 0x22))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(8.5))
                                        .text_color(c(kind_col))
                                        .child(kind_label),
                                )
                                .child(
                                    div()
                                        .w(px(va_w))
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .text_color(c(t.syn_address))
                                        .child(theme::format_va(target, false)),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .text_color(c(t.text_secondary))
                                        .child(ctx_name),
                                )
                        }))
                        .when(remaining > 0 && can_popout, |col| {
                            col.child(
                                div()
                                    .id(if jump_to_from {
                                        "insp-xref-more-to"
                                    } else {
                                        "insp-xref-more-from"
                                    })
                                    .h(px(22.0))
                                    .px(px(10.0))
                                    .border_t_1()
                                    .border_color(c(t.border_subtle))
                                    .flex()
                                    .items_center()
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(9.5))
                                    .text_color(c(t.accent))
                                    .cursor_pointer()
                                    .hover(|st| st.bg(c(t.bg_hover)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _ev, window, cx| {
                                            this.open_modal(
                                                ActiveModal::Xrefs(cur_va),
                                                window,
                                                cx,
                                            );
                                        }),
                                    )
                                    .child(format!("Show all {total} references\u{2026}")),
                            )
                        }),
                )
            }
        })
}

fn render_data_decoder_section(
    va: u64,
    bytes: &[u8],
    little_endian: bool,
    is_hex_view: bool,
    panel_width: f32,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let expanded = if is_hex_view {
        DATA_HEX_EXPANDED.load(Ordering::Relaxed)
    } else {
        DATA_EXPANDED.load(Ordering::Relaxed)
    };
    let endian_tag = if little_endian { "LE" } else { "BE" };
    let val_chars = (((panel_width - 20.0 - 54.0 - 8.0).max(52.0)) / 6.0) as usize;

    let rows: Vec<(&'static str, String)> = if !expanded {
        Vec::new()
    } else if bytes.is_empty() {
        vec![("Bytes", "unmapped".to_string())]
    } else {
        let hex_preview: String = bytes
            .iter()
            .take(8)
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let b0 = bytes[0];
        let u16v = (bytes.len() >= 2).then(|| {
            let arr = [bytes[0], bytes[1]];
            if little_endian {
                u16::from_le_bytes(arr)
            } else {
                u16::from_be_bytes(arr)
            }
        });
        let u32v = (bytes.len() >= 4).then(|| {
            let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
            if little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        });
        let u64v = (bytes.len() >= 8).then(|| {
            let arr = [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ];
            if little_endian {
                u64::from_le_bytes(arr)
            } else {
                u64::from_be_bytes(arr)
            }
        });
        let (text_label, text_preview) = decode_utf8_preview(bytes, 14);
        let utf16_units: Vec<u16> = bytes
            .chunks_exact(2)
            .take(8)
            .map(|ch| {
                if little_endian {
                    u16::from_le_bytes([ch[0], ch[1]])
                } else {
                    u16::from_be_bytes([ch[0], ch[1]])
                }
            })
            .take_while(|&u| u != 0)
            .collect();
        let utf16_printable = utf16_units.len() >= 2
            && utf16_units
                .iter()
                .all(|&u| (0x20..=0x7E).contains(&u) || u == 0x09);
        let utf16: String = if utf16_printable {
            utf16_units
                .iter()
                .filter_map(|&u| char::from_u32(u as u32))
                .collect()
        } else {
            String::new()
        };

        let mut r = vec![
            ("Hex", hex_preview),
            ("u8 / i8", format!("0x{b0:02X} ({} / {})", b0, b0 as i8)),
        ];
        if let Some(v) = u16v {
            r.push(("u16 / i16", format!("0x{v:04X} ({} / {})", v, v as i16)));
        }
        if let Some(v) = u32v {
            r.push(("u32 / i32", format!("0x{v:08X} ({})", v as i32)));
            r.push(("f32", format_compact_f32(f32::from_bits(v))));
        }
        if let Some(v) = u64v {
            r.push(("u64", format!("0x{v:016X}")));
            r.push(("f64", format_compact_f64(f64::from_bits(v))));
        }
        if !text_preview.is_empty() {
            r.push((text_label, format!("\"{text_preview}\"")));
        }
        if !utf16.is_empty() {
            r.push(("UTF-16", format!("L\"{utf16}\"")));
        }
        r
    };

    div()
        .flex()
        .flex_col()
        .border_b_1()
        .border_color(c(t.border_subtle))
        .child(
            div()
                .id("insp-sec-data")
                .h(px(24.0))
                .px(px(10.0))
                .bg(c(t.bg_surface))
                .when(expanded, |d| {
                    d.border_b_1().border_color(c(t.border_subtle))
                })
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .cursor_pointer()
                .hover(|st| st.bg(c(t.bg_hover)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |_this, _ev, _w, cx| {
                        if is_hex_view {
                            DATA_HEX_EXPANDED.fetch_xor(true, Ordering::Relaxed);
                        } else {
                            DATA_EXPANDED.fetch_xor(true, Ordering::Relaxed);
                        }
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .min_w_0()
                        .child(theme::render_chevron_glyph(expanded, 9.0, t.text_muted))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(9.5))
                                .text_color(c(t.text_secondary))
                                .whitespace_nowrap()
                                .child("Data Inspector"),
                        )
                        .child(
                            div()
                                .px(px(4.0))
                                .py(px(0.5))
                                .rounded(px(theme::RADIUS_BADGE))
                                .bg(c(t.bg_elevated))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(8.0))
                                .text_color(c(t.text_muted))
                                .child(endian_tag),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .font_family(if is_hex_view && !expanded {
                            theme::FONT_UI
                        } else {
                            theme::FONT_MONO
                        })
                        .text_size(px(9.0))
                        .text_color(c(t.text_muted))
                        .whitespace_nowrap()
                        .child(if is_hex_view && !expanded {
                            "Shown in Hex".to_string()
                        } else {
                            theme::format_va(va, true)
                        }),
                ),
        )
        .when(expanded, |d| {
            d.child(
                div()
                    .flex()
                    .flex_col()
                    .py(px(2.0))
                    .children(rows.into_iter().enumerate().map(|(i, (k, v))| {
                        let v_disp = theme::truncate_ellipsis(&v, val_chars.max(10));
                        div()
                            .h(px(20.0))
                            .px(px(10.0))
                            .bg(if i % 2 == 1 {
                                c(t.bg_row_alt)
                            } else {
                                c(t.bg_panel)
                            })
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w(px(54.0))
                                    .flex_shrink_0()
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(9.5))
                                    .text_color(c(t.text_muted))
                                    .whitespace_nowrap()
                                    .child(k),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(10.0))
                                    .text_color(c(t.text_primary))
                                    .child(v_disp),
                            )
                    })),
            )
        })
}

fn decode_utf8_preview(bytes: &[u8], max_chars: usize) -> (&'static str, String) {
    let nul_pos = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let slice = &bytes[..nul_pos];
    if slice.is_empty() {
        return ("ASCII", String::new());
    }
    let mut out = String::new();
    let mut has_unicode = false;
    let mut idx = 0usize;
    let mut count = 0usize;
    while idx < slice.len() && count < max_chars {
        match std::str::from_utf8(&slice[idx..]) {
            Ok(valid) => {
                for ch in valid.chars() {
                    if count >= max_chars {
                        break;
                    }
                    if ch.is_control() {
                        out.push('.');
                    } else {
                        if !ch.is_ascii() {
                            has_unicode = true;
                        }
                        out.push(ch);
                    }
                    count += 1;
                }
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if good > 0 {
                    if let Ok(prefix) = std::str::from_utf8(&slice[idx..idx + good]) {
                        for ch in prefix.chars() {
                            if count >= max_chars {
                                break;
                            }
                            if ch.is_control() {
                                out.push('.');
                            } else {
                                if !ch.is_ascii() {
                                    has_unicode = true;
                                }
                                out.push(ch);
                            }
                            count += 1;
                        }
                    }
                    idx += good;
                }
                if count >= max_chars {
                    break;
                }
                match err.error_len() {
                    Some(bad_len) => {
                        out.push('.');
                        count += 1;
                        idx += bad_len;
                    }
                    None => break, // incomplete trailing UTF-8 sequence at read boundary
                }
            }
        }
    }
    (if has_unicode { "UTF-8" } else { "ASCII" }, out)
}

fn format_compact_f32(v: f32) -> String {
    if !v.is_finite() {
        format!("{v}")
    } else if v == 0.0 {
        "0.0".to_string()
    } else if v.abs() >= 1e7 || v.abs() < 1e-4 {
        format!("{v:.4e}")
    } else {
        format!("{v:.5}")
    }
}

fn format_compact_f64(v: f64) -> String {
    if !v.is_finite() {
        format!("{v}")
    } else if v == 0.0 {
        "0.0".to_string()
    } else if v.abs() >= 1e7 || v.abs() < 1e-4 {
        format!("{v:.4e}")
    } else {
        format!("{v:.6}")
    }
}

fn read_effective_bytes(s: &WorkspaceState, va: u64, len: usize) -> Vec<u8> {
    let Some(analysis) = &s.analysis else {
        return Vec::new();
    };
    let Some(raw) = analysis.image.read_bytes(va, len) else {
        return Vec::new();
    };
    let mut out = raw.to_vec();
    for patch in &s.annotations.patches {
        let p_end = patch.va.saturating_add(patch.patched.len() as u64);
        for (i, b) in out.iter_mut().enumerate() {
            let bva = va.saturating_add(i as u64);
            if bva >= patch.va && bva < p_end {
                *b = patch.patched[(bva - patch.va) as usize];
            }
        }
    }
    out
}

fn action_chip(
    id: &'static str,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let t = theme::p();
    div()
        .id(id)
        .flex_1()
        .min_w_0()
        .h(px(22.0))
        .px(px(3.0))
        .rounded(px(theme::RADIUS_CONTROL))
        .border_1()
        .border_color(if active {
            ca(t.accent, 0xB0)
        } else {
            c(t.border)
        })
        .bg(if active {
            c(t.accent_dim)
        } else {
            c(t.bg_surface)
        })
        .flex()
        .items_center()
        .justify_center()
        .whitespace_nowrap()
        .overflow_hidden()
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(9.5))
        .text_color(if active {
            c(t.accent)
        } else {
            c(t.text_secondary)
        })
        .cursor_pointer()
        .hover(|s| {
            s.bg(if active {
                ca(t.accent, 0x33)
            } else {
                c(t.bg_hover)
            })
            .text_color(c(t.text_primary))
        })
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}
