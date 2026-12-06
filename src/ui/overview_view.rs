use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, StatefulInteractiveElement,
    Styled, Window, div, px,
};

use crate::ui::state::ViewMode;
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::RelroLevel;

pub fn render_overview_view(
    ws: &mut VoidWorkspace,
    _window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let Some(analysis) = &ws.state.analysis else {
        return render_welcome_view(ws, t, cx).into_any_element();
    };

    let img = &analysis.image;
    let sec = &img.security;

    let (relro_val, relro_col) = match sec.relro {
        RelroLevel::Full => ("FULL", t.status_ok),
        RelroLevel::Partial => ("PARTIAL", t.status_warn),
        RelroLevel::None => ("NONE", t.text_muted),
    };

    let endian_bits = format!(
        "{}-bit {}",
        if img.is_64bit { 64 } else { 32 },
        if img.little_endian { "LE" } else { "BE" }
    );

    let total_xrefs: usize = analysis.xrefs_to.values().map(Vec::len).sum();
    let entry_va = img.entry_point;

    // Notable functions: exports first, then top-14 largest analyzed functions (O(N), zero full-vec sort!)
    let mut top_funcs: Vec<(u64, String, u64, usize, usize, bool)> = Vec::with_capacity(16);
    for f in &analysis.functions {
        if f.is_export && top_funcs.len() < 8 {
            top_funcs.push((
                f.va,
                ws.state.display_func_name(f).to_string(),
                f.size,
                f.block_count,
                f.cyclomatic_complexity,
                true,
            ));
        }
    }
    let mut largest_indices: Vec<(u64, usize)> = Vec::with_capacity(15);
    for (idx, f) in analysis.functions.iter().enumerate() {
        if largest_indices.len() < 14 || f.size > largest_indices.last().map_or(0, |x| x.0) {
            let pos = largest_indices.partition_point(|x| x.0 >= f.size);
            if pos < 14 {
                largest_indices.insert(pos, (f.size, idx));
                if largest_indices.len() > 14 {
                    largest_indices.pop();
                }
            }
        }
    }
    for (_, idx) in largest_indices {
        if top_funcs.len() >= 14 {
            break;
        }
        let f = &analysis.functions[idx];
        if !top_funcs.iter().any(|(va, ..)| *va == f.va) {
            top_funcs.push((
                f.va,
                ws.state.display_func_name(f).to_string(),
                f.size,
                f.block_count,
                f.cyclomatic_complexity,
                f.is_export,
            ));
        }
    }

    // Notable imports
    let top_imports: Vec<(u64, String, String)> = img
        .imports
        .iter()
        .take(8)
        .map(|imp| {
            (
                imp.va,
                ws.state.display_symbol_name(imp).to_string(),
                imp.library.clone().unwrap_or_else(|| "extern".to_string()),
            )
        })
        .collect();

    // High-signal strings: O(N) top-8 scan by (xref_count desc, len desc) — zero full-vec sort!
    let mut top_str_idx: Vec<((usize, usize), usize)> = Vec::with_capacity(9);
    for (idx, s) in analysis.strings.iter().enumerate() {
        let key = (s.xref_count, s.value.len());
        if top_str_idx.len() < 8 || key > top_str_idx.last().map_or((0, 0), |x| x.0) {
            let pos = top_str_idx.partition_point(|x| x.0 >= key);
            if pos < 8 {
                top_str_idx.insert(pos, (key, idx));
                if top_str_idx.len() > 8 {
                    top_str_idx.pop();
                }
            }
        }
    }
    let top_strings: Vec<(u64, String, usize)> = top_str_idx
        .into_iter()
        .map(|(_, i)| {
            let s = &analysis.strings[i];
            (s.va, escape_preview(&s.value, 56), s.xref_count)
        })
        .collect();

    let sections = img.sections.clone();
    let file_name = img.file_name.clone();
    let file_path = img.path.clone();
    let format_name = img.format.display_name().to_string();
    let arch_name = img.arch.display_name().to_string();
    let file_size_str = format_bytes(img.file_size);
    let image_base = img.image_base;
    let overall_entropy = img.overall_entropy;
    let build_id = img.build_id.clone();
    let fn_count = analysis.functions.len();
    let str_count = analysis.strings.len();
    let exp_count = img.exports.len();
    let imp_count = img.imports.len() + img.delayed_imports.len();
    let reloc_count = img.relocations.len();
    let tls_count = img.tls_callbacks.len();
    let rich_count = img.rich_header.len();
    let analysis_ms = analysis.analysis_time_ms;

    div()
        .id("overview-scroll")
        .flex_1()
        .min_h_0()
        .h_full()
        .overflow_y_scroll()
        .p(px(12.0))
        .bg(c(t.bg_base))
        .flex()
        .flex_col()
        .gap(px(10.0))
        // 1. Binary Header, Metadata Strip & Mitigations Matrix
        .child(
            div()
                .bg(c(t.bg_panel))
                .border_1()
                .border_color(c(t.border))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                // Header strip
                .child(
                    div()
                        .h(px(28.0))
                        .px(px(10.0))
                        .bg(c(t.bg_surface))
                        .border_b_1()
                        .border_color(c(t.border))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .min_w_0()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .text_color(c(t.text_muted))
                                        .child("IMAGE"),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(12.0))
                                        .text_color(c(t.accent))
                                        .child(file_name),
                                )
                                .child(
                                    div()
                                        .min_w_0()
                                        .overflow_x_hidden()
                                        .whitespace_nowrap()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .text_color(c(t.text_muted))
                                        .child(file_path),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!("analyzed in {analysis_ms} ms")),
                        ),
                )
                // Dense key-value strip
                .child(
                    div()
                        .px(px(10.0))
                        .py(px(8.0))
                        .border_b_1()
                        .border_color(c(t.border_subtle))
                        .flex()
                        .flex_wrap()
                        .gap_x(px(18.0))
                        .gap_y(px(6.0))
                        .child(meta_kv(t, "FORMAT", &format_name))
                        .child(meta_kv(t, "ARCH", &arch_name))
                        .child(meta_kv(t, "ABI", &endian_bits))
                        .child(meta_kv(t, "SIZE", &file_size_str))
                        .child(
                            div()
                                .id("ov-entry-jump")
                                .flex()
                                .flex_col()
                                .gap(px(1.0))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        this.state.view_mode = ViewMode::Split;
                                        this.jump_to_va(entry_va, true, cx);
                                    }),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_muted))
                                        .child("ENTRY"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.5))
                                        .text_color(c(t.accent))
                                        .child(format!("0x{entry_va:08X}")),
                                ),
                        )
                        .child(meta_kv(t, "BASE", &format!("0x{image_base:08X}")))
                        .child(meta_kv(t, "ENTROPY", &format!("{overall_entropy:.3}")))
                        .child(meta_kv(t, "FUNCTIONS", &fn_count.to_string()))
                        .child(meta_kv(t, "EXPORTS", &exp_count.to_string()))
                        .child(meta_kv(t, "IMPORTS", &imp_count.to_string()))
                        .child(meta_kv(t, "STRINGS", &str_count.to_string()))
                        .child(meta_kv(t, "XREFS", &total_xrefs.to_string()))
                        .children((reloc_count > 0).then(|| meta_kv(t, "RELOCS", &reloc_count.to_string())))
                        .children((tls_count > 0).then(|| meta_kv(t, "TLS", &tls_count.to_string())))
                        .children((rich_count > 0).then(|| meta_kv(t, "RICH", &rich_count.to_string())))
                        .children(
                            build_id
                                .as_deref()
                                .map(|bid| meta_kv(t, "BUILD ID", &truncate_str(bid, 20))),
                        ),
                )
                // Flat tabular Security Mitigations Matrix (stacked compact cells — zero clipping at any width)
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_start()
                        .bg(c(t.bg_base))
                        .child(mitigation_cell(
                            t,
                            "PIE",
                            if sec.pie { "ON" } else { "OFF" },
                            if sec.pie { t.status_ok } else { t.text_muted },
                            false,
                        ))
                        .child(mitigation_cell(
                            t,
                            "NX",
                            if sec.nx { "ON" } else { "OFF" },
                            if sec.nx { t.status_ok } else { t.status_err },
                            true,
                        ))
                        .child(mitigation_cell(t, "RELRO", relro_val, relro_col, true))
                        .child(mitigation_cell(
                            t,
                            "CANARY",
                            if sec.stack_canary { "ON" } else { "OFF" },
                            if sec.stack_canary {
                                t.status_ok
                            } else {
                                t.text_muted
                            },
                            true,
                        ))
                        .child(mitigation_cell(
                            t,
                            "ASLR",
                            if sec.aslr { "ON" } else { "OFF" },
                            if sec.aslr { t.status_ok } else { t.text_muted },
                            true,
                        ))
                        .child(mitigation_cell(
                            t,
                            "CFG",
                            if sec.cfg { "ON" } else { "OFF" },
                            if sec.cfg { t.status_ok } else { t.text_muted },
                            true,
                        ))
                        .child(mitigation_cell(
                            t,
                            "STRIP",
                            if sec.stripped { "YES" } else { "NO" },
                            if sec.stripped {
                                t.status_warn
                            } else {
                                t.status_ok
                            },
                            true,
                        )),
                ),
        )
        // 2. Section Table & Shannon Entropy Profile
        .child(
            div()
                .bg(c(t.bg_panel))
                .border_1()
                .border_color(c(t.border))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(26.0))
                        .px(px(10.0))
                        .bg(c(t.bg_surface))
                        .border_b_1()
                        .border_color(c(t.border))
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
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .text_color(c(t.text_primary))
                                        .child("SECTIONS & SHANNON ENTROPY"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .text_color(c(t.text_muted))
                                        .child(format!("{} sections", sections.len())),
                                ),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("threshold > 7.20 = packed / encrypted"),
                        ),
                )
                // Column header (exact <=520px budget so numeric entropy NEVER clips)
                .child(
                    div()
                        .h(px(20.0))
                        .px(px(8.0))
                        .bg(c(t.bg_base))
                        .border_b_1()
                        .border_color(c(t.border_subtle))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child(div().w(px(108.0)).flex_shrink_0().child("SECTION"))
                        .child(div().w(px(66.0)).flex_shrink_0().child("VA"))
                        .child(div().w(px(58.0)).flex_shrink_0().child("OFF"))
                        .child(div().w(px(54.0)).flex_shrink_0().child("SIZE"))
                        .child(div().w(px(28.0)).flex_shrink_0().child("PERM"))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(64.0))
                                .flex()
                                .items_center()
                                .justify_between()
                                .child("0.0")
                                .child("4.0")
                                .child("7.2")
                                .child("8.0"),
                        )
                        .child(
                            div()
                                .w(px(42.0))
                                .flex_shrink_0()
                                .flex()
                                .justify_end()
                                .child("ENT"),
                        ),
                )
                .children(sections.into_iter().enumerate().map(|(i, s)| {
                    let ratio = (s.entropy / 8.0).clamp(0.0, 1.0) as f32;
                    let bar_col = if s.entropy > 7.2 {
                        t.status_err
                    } else if s.executable {
                        t.accent
                    } else {
                        t.status_ok
                    };
                    let sva = s.va;
                    let is_exec = s.executable;
                    let perm = format!(
                        "{}{}{}",
                        if s.readable { 'R' } else { '-' },
                        if s.writable { 'W' } else { '-' },
                        if s.executable { 'X' } else { '-' }
                    );
                    let row_bg = if i % 2 == 1 {
                        c(t.bg_row_alt)
                    } else {
                        c(t.bg_panel)
                    };
                    div()
                        .id(("ov-sec", i))
                        .h(px(21.0))
                        .px(px(8.0))
                        .bg(row_bg)
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .cursor_pointer()
                        .hover(|st| st.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                if !is_exec {
                                    this.state.view_mode = ViewMode::Hex;
                                } else {
                                    this.state.view_mode = ViewMode::Split;
                                }
                                this.jump_to_va(sva, true, cx);
                            }),
                        )
                        .child(
                            div()
                                .w(px(108.0))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(if is_exec {
                                    c(t.accent)
                                } else {
                                    c(t.text_primary)
                                })
                                .child(s.name),
                        )
                        .child(
                            div()
                                .w(px(66.0))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(10.0))
                                .text_color(c(t.syn_address))
                                .child(format_compact_va(s.va)),
                        )
                        .child(
                            div()
                                .w(px(58.0))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!("{:08x}", s.file_offset)),
                        )
                        .child(
                            div()
                                .w(px(54.0))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_size(px(10.0))
                                .text_color(c(t.text_secondary))
                                .child(format_bytes(s.size)),
                        )
                        .child(
                            div()
                                .w(px(28.0))
                                .flex_shrink_0()
                                .text_size(px(10.0))
                                .text_color(if is_exec {
                                    c(t.syn_ctrl)
                                } else if s.writable {
                                    c(t.accent_warm)
                                } else {
                                    c(t.text_secondary)
                                })
                                .child(perm),
                        )
                        .child(
                            div()
                                .relative()
                                .flex_1()
                                .min_w(px(64.0))
                                .h(px(7.0))
                                .bg(c(t.bg_base))
                                .border_1()
                                .border_color(c(t.border_subtle))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .h_full()
                                        .w(gpui::relative(ratio))
                                        .bg(c(bar_col)),
                                )
                                // 7.20 / 8.0 = 90% threshold hairline
                                .child(
                                    div()
                                        .absolute()
                                        .left(gpui::relative(0.90))
                                        .top(px(0.0))
                                        .w(px(1.0))
                                        .h_full()
                                        .bg(ca(t.status_err, 0x88)),
                                ),
                        )
                        .child(
                            div()
                                .w(px(42.0))
                                .flex_shrink_0()
                                .flex()
                                .justify_end()
                                .text_size(px(10.0))
                                .text_color(c(bar_col))
                                .child(format!("{:.3}", s.entropy)),
                        )
                })),
        )
        // 3. Bottom Two-Column Technical Summary Grids
        .child(
            div()
                .w_full()
                .flex()
                .gap(px(10.0))
                // Left: Notable Functions & Exports
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .bg(c(t.bg_panel))
                        .border_1()
                        .border_color(c(t.border))
                        .rounded(px(2.0))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .h(px(24.0))
                                .px(px(10.0))
                                .bg(c(t.bg_surface))
                                .border_b_1()
                                .border_color(c(t.border))
                                .flex()
                                .items_center()
                                .justify_between()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .child(
                                    div()
                                        .text_color(c(t.text_primary))
                                        .child("EXPORTS & LARGEST FUNCTIONS"),
                                )
                                .child(
                                    div()
                                        .text_color(c(t.text_muted))
                                        .child(format!("top {}", top_funcs.len())),
                                ),
                        )
                        .children(top_funcs.into_iter().enumerate().map(
                            |(i, (va, name, sz, blks, _cc, is_exp))| {
                                let row_bg = if i % 2 == 1 {
                                    c(t.bg_row_alt)
                                } else {
                                    c(t.bg_panel)
                                };
                                div()
                                    .id(("ov-fn", i))
                                    .h(px(21.0))
                                    .px(px(10.0))
                                    .bg(row_bg)
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(10.5))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(c(t.bg_hover)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _ev, _w, cx| {
                                            this.state.view_mode = ViewMode::Split;
                                            this.jump_to_va(va, true, cx);
                                        }),
                                    )
                                    .child(
                                        div()
                                            .w(px(62.0))
                                            .flex_shrink_0()
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .text_size(px(10.0))
                                            .text_color(c(t.syn_address))
                                            .child(format_compact_va(va)),
                                    )
                                    .child(
                                        div()
                                            .w(px(22.0))
                                            .flex_shrink_0()
                                            .text_size(px(9.0))
                                            .text_color(if is_exp {
                                                c(t.status_ok)
                                            } else {
                                                c(t.text_muted)
                                            })
                                            .child(if is_exp { "EXP" } else { "FN" }),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .pr(px(4.0))
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .text_color(c(t.syn_symbol))
                                            .child(name),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_size(px(9.5))
                                            .text_color(c(t.text_muted))
                                            .child(format!("{} B{blks}", format_bytes(sz))),
                                    )
                            },
                        )),
                )
                // Right: Key Imports & High-Signal Strings
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(10.0))
                        // Imports
                        .child(
                            div()
                                .bg(c(t.bg_panel))
                                .border_1()
                                .border_color(c(t.border))
                                .rounded(px(2.0))
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .h(px(24.0))
                                        .px(px(10.0))
                                        .bg(c(t.bg_surface))
                                        .border_b_1()
                                        .border_color(c(t.border))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .child(
                                            div()
                                                .text_color(c(t.text_primary))
                                                .child("KEY IMPORTS"),
                                        )
                                        .child(
                                            div()
                                                .text_color(c(t.text_muted))
                                                .child(format!("{imp_count} total")),
                                        ),
                                )
                                .children(if top_imports.is_empty() {
                                    vec![
                                        div()
                                            .px(px(10.0))
                                            .py(px(8.0))
                                            .font_family(theme::FONT_MONO)
                                            .text_size(px(10.5))
                                            .text_color(c(t.text_muted))
                                            .child("No dynamic imports")
                                            .into_any_element(),
                                    ]
                                } else {
                                    top_imports
                                        .into_iter()
                                        .enumerate()
                                        .map(|(i, (va, name, lib))| {
                                            let row_bg = if i % 2 == 1 {
                                                c(t.bg_row_alt)
                                            } else {
                                                c(t.bg_panel)
                                            };
                                            div()
                                                .id(("ov-imp", i))
                                                .h(px(20.0))
                                                .px(px(10.0))
                                                .bg(row_bg)
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .font_family(theme::FONT_MONO)
                                                .text_size(px(10.5))
                                                .cursor_pointer()
                                                .hover(|s| s.bg(c(t.bg_hover)))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _ev, _w, cx| {
                                                        if va != 0 {
                                                            this.jump_to_va(va, true, cx);
                                                        }
                                                    }),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .pr(px(6.0))
                                                        .overflow_hidden()
                                                        .text_ellipsis()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.text_primary))
                                                        .child(name),
                                                )
                                                .child(
                                                    div()
                                                        .max_w(px(110.0))
                                                        .flex_shrink_0()
                                                        .overflow_hidden()
                                                        .text_ellipsis()
                                                        .whitespace_nowrap()
                                                        .text_size(px(9.5))
                                                        .text_color(c(t.text_muted))
                                                        .child(lib),
                                                )
                                                .into_any_element()
                                        })
                                        .collect()
                                }),
                        )
                        // High-signal strings
                        .child(
                            div()
                                .bg(c(t.bg_panel))
                                .border_1()
                                .border_color(c(t.border))
                                .rounded(px(2.0))
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .h(px(24.0))
                                        .px(px(10.0))
                                        .bg(c(t.bg_surface))
                                        .border_b_1()
                                        .border_color(c(t.border))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .child(
                                            div()
                                                .text_color(c(t.text_primary))
                                                .child("REFERENCED STRINGS"),
                                        )
                                        .child(
                                            div()
                                                .text_color(c(t.text_muted))
                                                .child(format!("{str_count} total")),
                                        ),
                                )
                                .children(if top_strings.is_empty() {
                                    vec![
                                        div()
                                            .px(px(10.0))
                                            .py(px(8.0))
                                            .font_family(theme::FONT_MONO)
                                            .text_size(px(10.5))
                                            .text_color(c(t.text_muted))
                                            .child("No strings extracted")
                                            .into_any_element(),
                                    ]
                                } else {
                                    top_strings
                                        .into_iter()
                                        .enumerate()
                                        .map(|(i, (va, preview, xrefs))| {
                                            let row_bg = if i % 2 == 1 {
                                                c(t.bg_row_alt)
                                            } else {
                                                c(t.bg_panel)
                                            };
                                            div()
                                                .id(("ov-str", i))
                                                .h(px(20.0))
                                                .px(px(10.0))
                                                .bg(row_bg)
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .font_family(theme::FONT_MONO)
                                                .text_size(px(10.5))
                                                .cursor_pointer()
                                                .hover(|s| s.bg(c(t.bg_hover)))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _ev, _w, cx| {
                                                        this.state.view_mode = ViewMode::Hex;
                                                        this.jump_to_va(va, true, cx);
                                                    }),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(62.0))
                                                        .flex_shrink_0()
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_size(px(10.0))
                                                        .text_color(c(t.syn_address))
                                                        .child(format_compact_va(va)),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .pr(px(4.0))
                                                        .overflow_hidden()
                                                        .text_ellipsis()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.syn_string))
                                                        .child(format!("\"{preview}\"")),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_size(px(10.0))
                                                        .text_color(c(t.text_muted))
                                                        .child(format!("{xrefs}x")),
                                                )
                                                .into_any_element()
                                        })
                                        .collect()
                                }),
                        ),
                ),
        )
        .into_any_element()
}

fn render_welcome_view(
    ws: &VoidWorkspace,
    t: &ThemePalette,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let shortcuts: [(&str, &str); 10] = [
        ("Ctrl+O", "Open Binary (ELF / PE / Mach-O)"),
        ("G", "GoTo Virtual Address or Symbol"),
        ("X", "Show Cross-References Popup"),
        ("N", "Rename Function / Symbol"),
        ("Y", "Edit Prototype / Local Type"),
        (";", "Add / Edit Inline Comment"),
        ("Tab", "Switch Disasm <-> Pseudo-C"),
        ("Space", "Toggle Control-Flow Graph"),
        ("Alt+B", "AOB / Byte Pattern Search"),
        ("Ctrl+P", "Command Palette"),
    ];

    let mut card = div()
        .w(px(620.0))
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(2.0))
        .flex()
        .flex_col()
        // Header
        .child(
            div()
                .px(px(16.0))
                .py(px(12.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(div().w(px(3.0)).h(px(14.0)).bg(c(t.accent)))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(14.0))
                                .text_color(c(t.text_primary))
                                .child("VOID-REVERSE"),
                        ),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .text_color(c(t.text_muted))
                        .child("ELF · PE · MACH-O · x86 · x64 · ARM64 · ARM32"),
                ),
        )
        // Action row
        .child(
            div()
                .px(px(16.0))
                .py(px(12.0))
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("ov-open-btn")
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(2.0))
                        .bg(c(t.accent_dim))
                        .border_1()
                        .border_color(c(t.accent))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(c(t.text_primary))
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| this.open_binary_dialog(cx)),
                        )
                        .child("Open Binary  (Ctrl+O)"),
                )
                .child(
                    div()
                        .id("ov-load-proj-btn")
                        .px(px(12.0))
                        .py(px(6.0))
                        .rounded(px(2.0))
                        .bg(c(t.bg_elevated))
                        .border_1()
                        .border_color(c(t.border))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(c(t.text_secondary))
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| this.load_project_dialog(cx)),
                        )
                        .child("Load Project (.voidproj)"),
                ),
        );

    if !ws.state.recent_files.is_empty() {
        card = card.child(
            div()
                .px(px(16.0))
                .py(px(10.0))
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child("RECENT TARGETS"),
                )
                .children(ws.state.recent_files.iter().enumerate().map(|(i, r)| {
                    let p = r.path.clone();
                    div()
                        .id(("recent-bin", i))
                        .h(px(24.0))
                        .px(px(8.0))
                        .rounded(px(2.0))
                        .bg(c(t.bg_surface))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .font_family(theme::FONT_MONO)
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                this.start_loading_binary(p.clone(), cx);
                            }),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(11.0))
                                .text_color(c(t.accent))
                                .child(r.name.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_x_hidden()
                                .whitespace_nowrap()
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(r.path.clone()),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(10.0))
                                .text_color(c(t.text_secondary))
                                .child(r.summary.clone()),
                        )
                })),
        );
    }

    // Compact shortcut reference
    card = card.child(
        div()
            .px(px(16.0))
            .py(px(10.0))
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(9.5))
                    .text_color(c(t.text_muted))
                    .child("KEYBINDINGS"),
            )
            .child(
                div()
                    .flex()
                    .gap(px(16.0))
                    .child(shortcut_col(t, &shortcuts[..5]))
                    .child(shortcut_col(t, &shortcuts[5..])),
            ),
    );

    div()
        .id("overview-empty")
        .flex_1()
        .h_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(c(t.bg_base))
        .child(card)
}

fn shortcut_col(t: &ThemePalette, items: &[(&'static str, &'static str)]) -> impl IntoElement + use<> {
    div()
        .flex_1()
        .flex()
        .flex_col()
        .gap(px(3.0))
        .children(items.iter().map(|(k, desc)| {
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .child(
                    div()
                        .w(px(56.0))
                        .flex_shrink_0()
                        .text_color(c(t.accent_warm))
                        .child(*k),
                )
                .child(div().text_color(c(t.text_secondary)).child(*desc))
        }))
}

fn meta_kv(t: &ThemePalette, k: &'static str, v: &str) -> impl IntoElement + use<> {
    div()
        .flex()
        .flex_col()
        .gap(px(1.0))
        .child(
            div()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_muted))
                .child(k),
        )
        .child(
            div()
                .font_family(theme::FONT_MONO)
                .text_size(px(11.5))
                .text_color(c(t.text_primary))
                .child(v.to_string()),
        )
}

fn mitigation_cell(
    t: &ThemePalette,
    name: &'static str,
    status: &'static str,
    col: u32,
    left_border: bool,
) -> impl IntoElement + use<> {
    let mut cell = div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col();
    if left_border {
        cell = cell.border_l_1().border_color(c(t.border_subtle));
    }
    cell.child(div().h(px(2.0)).w_full().bg(c(col)))
        .child(
            div()
                .px(px(6.0))
                .py(px(4.0))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(1.0))
                .font_family(theme::FONT_MONO)
                .overflow_hidden()
                .whitespace_nowrap()
                .child(div().text_size(px(9.0)).text_color(c(t.text_muted)).child(name))
                .child(div().text_size(px(10.0)).text_color(c(col)).child(status)),
        )
}

fn format_compact_va(va: u64) -> String {
    if va > 0xFFFF_FFFF {
        format!("{va:x}")
    } else {
        format!("{va:08x}")
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('~');
        out
    }
}

fn escape_preview(s: &str, max_chars: usize) -> String {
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
