use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px,
};

use crate::ui::state::{ActiveModal, WorkspaceState};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::XrefKind;

pub fn render_inspector(
    ws: &mut VoidWorkspace,
    _window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let s = &ws.state;
    let va = s.current_va;
    let width = s.inspector_width.clamp(220.0, 520.0);

    let mut panel = div()
        .w(px(width))
        .flex_shrink_0()
        .h_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(c(t.bg_panel))
        .overflow_hidden();

    let Some(analysis) = &s.analysis else {
        return panel.child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(11.5))
                .text_color(c(t.text_muted))
                .child("Inspector idle"),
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

    // Top Function Summary + Action Toolbar
    panel = panel.child(
        div()
            .flex_shrink_0()
            .p(px(9.0))
            .border_b_1()
            .border_color(c(t.border))
            .flex()
            .flex_col()
            .gap(px(6.0))
            // Header row: INSPECTOR | VA
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .font_family(theme::FONT_MONO)
                            .text_size(px(9.5))
                            .text_color(c(t.text_muted))
                            .child("INSPECTOR"),
                    )
                    .child(
                        div()
                            .font_family(theme::FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(t.accent))
                            .child(format!("0x{va:08X}")),
                    ),
            )
            // Function identity + prototype + crisp 4-column metric bar (zero awkward wrap!)
            .child(if let Some(f) = func {
                let name = s.display_func_name(f).to_string();
                let proto = proto_str.unwrap_or_default();
                let lib_tag = f.library_match.clone();
                let raw_mangled = f
                    .demangled_name
                    .as_ref()
                    .filter(|d| d.as_str() != f.name.as_str())
                    .map(|_| f.name.clone());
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
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(12.0))
                                    .text_color(c(t.text_primary))
                                    .child(name),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(4.0))
                                    .py(px(1.0))
                                    .rounded(px(2.0))
                                    .bg(c(t.bg_elevated))
                                    .border_1()
                                    .border_color(c(t.border))
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(9.0))
                                    .text_color(c(t.syn_type))
                                    .child(cc_label),
                            ),
                    )
                    .when_some(raw_mangled, |d, raw| {
                        d.child(
                            div()
                                .overflow_hidden()
                                .text_ellipsis()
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
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.status_ok))
                                .child(format!("FLIRT: {lib}")),
                        )
                    })
                    .child(
                        div()
                            .px(px(6.0))
                            .py(px(4.0))
                            .rounded(px(2.0))
                            .bg(c(t.bg_base))
                            .border_1()
                            .border_color(c(t.border_subtle))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .font_family(theme::FONT_MONO)
                            .text_size(px(10.0))
                            .text_color(c(t.syn_symbol))
                            .child(proto),
                    )
                    // Crisp 4-cell equal metric strip (never wraps an orphan metric!)
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .bg(c(t.bg_surface))
                            .border_1()
                            .border_color(c(t.border_subtle))
                            .rounded(px(2.0))
                            .child(metric_cell("SIZE", format!("{}B", f.size), true))
                            .child(metric_cell("BLKS", f.block_count.to_string(), true))
                            .child(metric_cell("CC", f.cyclomatic_complexity.to_string(), true))
                            .child(metric_cell("INSN", f.insn_count.to_string(), false)),
                    )
                    .into_any_element()
            } else {
                let sec = analysis
                    .image
                    .section_at_va(va)
                    .map(|sc| sc.name.clone())
                    .unwrap_or_else(|| "unmapped".to_string());
                div()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(10.5))
                    .text_color(c(t.text_secondary))
                    .child(format!("Data / {sec}"))
                    .into_any_element()
            })
            // Compact single-row flat action buttons
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap(px(3.0))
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
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            let target = this.state.current_va;
                            this.open_modal(ActiveModal::Comment(target), window, cx);
                        }),
                    ))
                    .child(action_chip(
                        "insp-bm",
                        if is_bookmarked { "Mark*" } else { "Mark" },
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
                d.child(
                    div()
                        .p(px(5.0))
                        .rounded(px(2.0))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .text_color(c(t.syn_comment))
                        .child(format!("; {cmt}")),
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
                    .unwrap_or_else(|| format!("sub_{callee:x}")),
            });
        }
        for &str_va in f.string_refs.iter().take(24) {
            let preview = s
                .string_at_va(str_va)
                .map(|st| format!("\"{}\"", st.value.chars().take(36).collect::<String>()))
                .unwrap_or_else(|| format!("0x{str_va:x}"));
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
                d.child(render_stack_frame_section(frame_size, &stack_slots))
            })
            .child(xref_section(
                "XREFs TO",
                &func_xrefs_to,
                true,
                va,
                s,
                cx,
            ))
            .child(xref_section(
                "XREFs FROM / CALLEES",
                &xrefs_from,
                false,
                va,
                s,
                cx,
            ))
            .child(render_data_decoder_section(va, &data_bytes)),
    );

    panel
}

fn metric_cell(label: &'static str, val: String, border_r: bool) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex_1()
        .min_w_0()
        .py(px(4.0))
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
                .font_family(theme::FONT_MONO)
                .text_size(px(8.5))
                .text_color(c(t.text_muted))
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
) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex()
        .flex_col()
        .border_b_1()
        .border_color(c(t.border))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(9.0))
                .py(px(5.0))
                .bg(c(t.bg_surface))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_secondary))
                .child("STACK FRAME")
                .child(
                    div()
                        .text_color(c(t.text_muted))
                        .child(format!("0x{frame_size:X} B")),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .py(px(2.0))
                .children(slots.iter().take(12).map(|slot| {
                    let off_str = if slot.offset < 0 {
                        format!("-0x{:X}", (-slot.offset) as u64)
                    } else {
                        format!("+0x{:X}", slot.offset as u64)
                    };
                    div()
                        .h(px(20.0))
                        .px(px(9.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .child(
                            div()
                                .w(px(50.0))
                                .flex_shrink_0()
                                .text_color(c(t.syn_address))
                                .child(off_str),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(if slot.is_saved_reg {
                                    c(t.text_muted)
                                } else {
                                    c(t.text_primary)
                                })
                                .child(slot.name.clone()),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(c(t.syn_type))
                                .child(slot.ty.clone()),
                        )
                })),
        )
}

fn xref_section(
    title: &str,
    entries: &[void_reverse::core::types::XrefEntry],
    jump_to_from: bool,
    cur_va: u64,
    s: &WorkspaceState,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let total = entries.len();
    let shown: Vec<_> = entries.iter().take(48).cloned().collect();

    div()
        .flex()
        .flex_col()
        .border_b_1()
        .border_color(c(t.border))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(9.0))
                .py(px(5.0))
                .bg(c(t.bg_surface))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_secondary))
                .child(title.to_string())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id(if jump_to_from { "insp-xref-pop-to" } else { "insp-xref-pop-from" })
                                .text_size(px(9.0))
                                .text_color(c(t.accent))
                                .cursor_pointer()
                                .hover(|st| st.text_color(c(t.text_primary)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, window, cx| {
                                        if cur_va != 0 {
                                            this.open_modal(ActiveModal::Xrefs(cur_va), window, cx);
                                        }
                                    }),
                                )
                                .child("[X]"),
                        )
                        .child(div().text_color(c(t.text_muted)).child(format!("{total}"))),
                ),
        )
        .child(if shown.is_empty() {
            div()
                .px(px(9.0))
                .py(px(6.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .text_color(c(t.text_muted))
                .child("None")
                .into_any_element()
        } else {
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
                    let ctx_name = if jump_to_from {
                        x.from_func_va
                            .and_then(|fv| s.resolve_name_at_va(fv))
                            .unwrap_or_else(|| x.insn_text.clone())
                    } else {
                        x.insn_text.clone()
                    };
                    div()
                        .id(("xref-row", if jump_to_from { i } else { i + 10000 }))
                        .h(px(21.0))
                        .w_full()
                        .px(px(9.0))
                        .flex()
                        .items_center()
                        .gap(px(5.0))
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
                                .w(px(30.0))
                                .flex_shrink_0()
                                .text_center()
                                .rounded(px(1.5))
                                .bg(ca(kind_col, 0x20))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(8.5))
                                .text_color(c(kind_col))
                                .child(kind_label),
                        )
                        .child(
                            div()
                                .w(px(58.0))
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.syn_address))
                                .child(format!("{target:08x}")),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .pr(px(6.0))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .child(ctx_name),
                        )
                }))
                .into_any_element()
        })
}

fn render_data_decoder_section(va: u64, bytes: &[u8]) -> impl IntoElement {
    let t = theme::p();
    let hex_preview = if bytes.is_empty() {
        "-".to_string()
    } else {
        bytes
            .iter()
            .take(8)
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    };

    let rows: Vec<(&'static str, String)> = if bytes.is_empty() {
        vec![("Bytes", "unmapped".to_string())]
    } else {
        let b0 = bytes[0];
        let u16v = (bytes.len() >= 2).then(|| u16::from_le_bytes([bytes[0], bytes[1]]));
        let u32v = (bytes.len() >= 4)
            .then(|| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
        let u64v = (bytes.len() >= 8).then(|| {
            u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        });
        let ascii: String = bytes
            .iter()
            .take(12)
            .take_while(|&&b| b != 0)
            .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
            .collect();
        let utf16_units: Vec<u16> = bytes
            .chunks_exact(2)
            .take(8)
            .map(|ch| u16::from_le_bytes([ch[0], ch[1]]))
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
            ("HEX", hex_preview),
            ("u8/i8", format!("0x{b0:02X} ({} / {})", b0, b0 as i8)),
        ];
        if let Some(v) = u16v {
            r.push(("u16/i16", format!("0x{v:04X} ({} / {})", v, v as i16)));
        }
        if let Some(v) = u32v {
            r.push(("u32/i32", format!("0x{v:08X} ({})", v as i32)));
            r.push(("f32", format_compact_f32(f32::from_bits(v))));
        }
        if let Some(v) = u64v {
            r.push(("u64", format!("0x{v:016X}")));
            r.push(("f64", format_compact_f64(f64::from_bits(v))));
        }
        if !ascii.is_empty() {
            r.push(("ASCII", format!("\"{ascii}\"")));
        }
        if !utf16.is_empty() {
            r.push(("UTF16", format!("L\"{utf16}\"")));
        }
        r
    };

    div()
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(9.0))
                .py(px(5.0))
                .bg(c(t.bg_surface))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_secondary))
                .child("DATA INSPECTOR")
                .child(
                    div()
                        .text_color(c(t.text_muted))
                        .child(format!("@{va:08x}")),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .py(px(3.0))
                .children(rows.into_iter().map(|(k, v)| {
                    div()
                        .h(px(19.0))
                        .px(px(9.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .child(
                            div()
                                .w(px(46.0))
                                .flex_shrink_0()
                                .text_color(c(t.text_muted))
                                .child(k),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.text_primary))
                                .child(v),
                        )
                })),
        )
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
        .py(px(3.0))
        .px(px(3.0))
        .rounded(px(2.0))
        .border_1()
        .border_color(if active { c(t.accent) } else { c(t.border) })
        .bg(if active {
            c(t.accent_dim)
        } else {
            c(t.bg_surface)
        })
        .text_center()
        .whitespace_nowrap()
        .overflow_hidden()
        .font_family(theme::FONT_MONO)
        .text_size(px(9.5))
        .text_color(if active {
            c(t.accent)
        } else {
            c(t.text_secondary)
        })
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}
