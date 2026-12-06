use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use gpui::{
    Context, FontWeight, Image, ImageFormat, InteractiveElement, IntoElement, MouseButton,
    ParentElement, StatefulInteractiveElement, Styled, Window, div, img, px,
};

use crate::ui::disasm_view::{
    PANE_HEADER_H_PX, PRIMARY_BLUE_BG, PRIMARY_BLUE_BORDER, PRIMARY_BLUE_HOVER, VIEW_ROW_H_PX,
    format_compact_va, va_col_width,
};
use crate::ui::state::{ViewMode, WorkspaceState};
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{BinaryFormat, RelroLevel};

fn app_icon_image() -> Arc<Image> {
    static ICON: OnceLock<Arc<Image>> = OnceLock::new();
    ICON.get_or_init(|| {
        Arc::new(Image::from_bytes(
            ImageFormat::Png,
            include_bytes!("../../assets/app.png").to_vec(),
        ))
    })
    .clone()
}

#[derive(Clone, PartialEq, Eq)]
struct OverviewCacheKey {
    bytes_ptr: usize,
    path: String,
    fn_count: usize,
    str_count: usize,
    analysis_ms: u64,
    demangle_names: bool,
    renames_hash: u64,
}

#[derive(Clone)]
struct SectionSnap {
    name: String,
    va: u64,
    file_offset: u64,
    size: u64,
    entropy: f64,
    readable: bool,
    writable: bool,
    executable: bool,
}

struct OverviewSummary {
    total_xrefs: usize,
    max_va: u64,
    max_file_offset: u64,
    has_high_entropy: bool,
    sections: Vec<SectionSnap>,
    top_funcs: Vec<(u64, String, u64, usize, usize, bool)>,
    top_imports: Vec<(u64, String, String, bool)>,
    top_strings: Vec<(u64, String, usize)>,
}

thread_local! {
    static OVERVIEW_CACHE: RefCell<Option<(OverviewCacheKey, Arc<OverviewSummary>)>> =
        const { RefCell::new(None) };
}

fn get_or_build_summary(s: &WorkspaceState) -> Option<Arc<OverviewSummary>> {
    let analysis = s.analysis.as_ref()?;
    let img = &analysis.image;

    let mut renames_hash: u64 = s.annotations.renames.len() as u64;
    for (va, name) in &s.annotations.renames {
        let mut h = DefaultHasher::new();
        va.hash(&mut h);
        name.hash(&mut h);
        renames_hash ^= h.finish().rotate_left((*va & 63) as u32);
    }

    let key = OverviewCacheKey {
        bytes_ptr: Arc::as_ptr(&analysis.image) as usize,
        path: img.path.clone(),
        fn_count: analysis.functions.len(),
        str_count: analysis.strings.len(),
        analysis_ms: analysis.analysis_time_ms,
        demangle_names: s.demangle_names,
        renames_hash,
    };

    OVERVIEW_CACHE.with(|cell| {
        if let Some((cached_key, cached)) = cell.borrow().as_ref()
            && *cached_key == key
        {
            return Some(cached.clone());
        }

        let total_xrefs: usize = analysis.xrefs_to.values().map(Vec::len).sum();
        let mut max_va = img.entry_point.max(img.image_base);
        let mut max_file_offset: u64 = 0;
        let mut has_high_entropy = false;

        let sections: Vec<SectionSnap> = img
            .sections
            .iter()
            .map(|sec| {
                if sec.va > max_va {
                    max_va = sec.va;
                }
                if sec.file_offset > max_file_offset {
                    max_file_offset = sec.file_offset;
                }
                if sec.entropy > 7.2 {
                    has_high_entropy = true;
                }
                SectionSnap {
                    name: sec.name.clone(),
                    va: sec.va,
                    file_offset: sec.file_offset,
                    size: sec.size,
                    entropy: sec.entropy,
                    readable: sec.readable,
                    writable: sec.writable,
                    executable: sec.executable,
                }
            })
            .collect();

        // Notable functions: exports first (up to 8), then top-14 largest analyzed functions (O(N))
        let mut top_funcs: Vec<(u64, String, u64, usize, usize, bool)> = Vec::with_capacity(14);
        for f in &analysis.functions {
            if f.va > max_va {
                max_va = f.va;
            }
            if f.is_export && top_funcs.len() < 8 {
                top_funcs.push((
                    f.va,
                    s.display_func_name(f).to_string(),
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
                    s.display_func_name(f).to_string(),
                    f.size,
                    f.block_count,
                    f.cyclomatic_complexity,
                    f.is_export,
                ));
            }
        }

        // Notable imports (fill remaining slots with delayed imports when present)
        let mut top_imports: Vec<(u64, String, String, bool)> = Vec::with_capacity(8);
        for imp in img.imports.iter().take(8) {
            top_imports.push((
                imp.va,
                s.display_symbol_name(imp).to_string(),
                imp.library.clone().unwrap_or_else(|| "extern".to_string()),
                false,
            ));
        }
        if top_imports.len() < 8 {
            let need = 8 - top_imports.len();
            for imp in img.delayed_imports.iter().take(need) {
                top_imports.push((
                    imp.va,
                    s.display_symbol_name(imp).to_string(),
                    imp.library.clone().unwrap_or_else(|| "extern".to_string()),
                    true,
                ));
            }
        }

        // High-signal strings: O(N) top-8 scan by (xref_count desc, len desc)
        let mut top_str_idx: Vec<((usize, usize), usize)> = Vec::with_capacity(9);
        for (idx, st) in analysis.strings.iter().enumerate() {
            if st.va > max_va {
                max_va = st.va;
            }
            let key_s = (st.xref_count, st.value.len());
            if top_str_idx.len() < 8 || key_s > top_str_idx.last().map_or((0, 0), |x| x.0) {
                let pos = top_str_idx.partition_point(|x| x.0 >= key_s);
                if pos < 8 {
                    top_str_idx.insert(pos, (key_s, idx));
                    if top_str_idx.len() > 8 {
                        top_str_idx.pop();
                    }
                }
            }
        }
        let top_strings: Vec<(u64, String, usize)> = top_str_idx
            .into_iter()
            .map(|(_, i)| {
                let st = &analysis.strings[i];
                (st.va, escape_preview(&st.value, 56), st.xref_count)
            })
            .collect();

        let summary = Arc::new(OverviewSummary {
            total_xrefs,
            max_va,
            max_file_offset,
            has_high_entropy,
            sections,
            top_funcs,
            top_imports,
            top_strings,
        });
        *cell.borrow_mut() = Some((key, summary.clone()));
        Some(summary)
    })
}

fn estimate_center_width(ws: &VoidWorkspace, window: &Window) -> f32 {
    let vw: f32 = window.viewport_size().width.into();
    if ws.state.analysis.is_none() {
        return vw.max(260.0);
    }
    let left = if ws.state.show_sidebar {
        ws.state.sidebar_width + 4.0
    } else {
        0.0
    };
    let right = if ws.state.show_inspector {
        ws.state.inspector_width + 4.0
    } else {
        0.0
    };
    (vw - left - right).max(260.0)
}

fn estimate_center_height(ws: &VoidWorkspace, window: &Window) -> f32 {
    let vh: f32 = window.viewport_size().height.into();
    let drawer = if ws.state.show_bottom {
        ws.state.drawer_height + 5.0
    } else {
        0.0
    };
    // Titlebar (~34) + toolbar (~34) + statusbar (~24) + borders (~6) = 98px
    (vh - 98.0 - drawer).max(0.0)
}

pub fn render_overview_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let center_w = estimate_center_width(ws, window);
    let center_h = estimate_center_height(ws, window);
    let Some(summary) = get_or_build_summary(&ws.state) else {
        return render_welcome_view(ws, t, center_w, center_h, cx).into_any_element();
    };
    let Some(analysis) = &ws.state.analysis else {
        return render_welcome_view(ws, t, center_w, center_h, cx).into_any_element();
    };

    let img = &analysis.image;
    let sec = &img.security;
    let format = img.format;

    let endian_bits = format!(
        "{}-bit {}",
        if img.is_64bit { 64 } else { 32 },
        if img.little_endian { "LE" } else { "BE" }
    );

    let entry_va = img.entry_point;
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

    let sec_va_w = va_col_width(summary.max_va, 10.0, 8.0);
    let sec_off_w = va_col_width(summary.max_file_offset, 10.0, 6.0);
    let list_va_w = va_col_width(summary.max_va, 10.0, 6.0);
    let stack_bottom = center_w < 600.0;
    let show_cc = center_w >= 760.0 || stack_bottom;

    // Format-accurate Security Mitigations matrix (never shows ELF PIE/RELRO on Windows PE!)
    let mitigations_row = build_mitigations_strip(t, format, sec);

    let left_funcs_card = {
        let base = if stack_bottom {
            div().w_full().flex_shrink_0()
        } else {
            div().flex_1().min_w_0()
        };
        base
            .bg(c(t.bg_panel))
            .border_1()
            .border_color(c(t.border))
            .rounded(px(4.0))
            .overflow_hidden()
            .flex()
            .flex_col()
    }
        .child(
            div()
                .h(px(PANE_HEADER_H_PX))
                .px(px(10.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(10.5))
                        .text_color(c(t.text_primary))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child("Exports & Largest Functions"),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child(if summary.top_funcs.is_empty() {
                            "0 total".to_string()
                        } else {
                            format!("top {}", summary.top_funcs.len())
                        }),
                ),
        )
        .children(if summary.top_funcs.is_empty() {
            vec![
                div()
                    .px(px(10.0))
                    .py(px(12.0))
                    .font_family(theme::FONT_UI)
                    .text_size(px(11.0))
                    .text_color(c(t.text_muted))
                    .child("No functions discovered in this image")
                    .into_any_element(),
            ]
        } else {
            summary
                .top_funcs
                .iter()
                .enumerate()
                .map(|(i, (va, name, sz, blks, cc, is_exp))| {
                    let va = *va;
                    let row_bg = if i % 2 == 1 {
                        c(t.bg_row_alt)
                    } else {
                        c(t.bg_panel)
                    };
                    let meta_str = if show_cc && *cc > 1 {
                        format!("{} · {blks} blk · cc {cc}", format_bytes(*sz))
                    } else {
                        format!("{} · {blks} blk", format_bytes(*sz))
                    };
                    div()
                        .id(("ov-fn", i))
                        .h(px(VIEW_ROW_H_PX))
                        .px(px(10.0))
                        .bg(row_bg)
                        .flex()
                        .items_center()
                        .gap(px(7.0))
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
                                .w(px(list_va_w))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_size(px(10.0))
                                .text_color(c(t.syn_address))
                                .child(format_compact_va(va)),
                        )
                        .child(
                            div()
                                .w(px(24.0))
                                .flex_shrink_0()
                                .text_size(px(9.0))
                                .text_color(if *is_exp {
                                    c(t.status_ok)
                                } else {
                                    c(t.text_muted)
                                })
                                .child(if *is_exp { "EXP" } else { "FN" }),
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
                                .child(name.clone()),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .whitespace_nowrap()
                                .child(meta_str),
                        )
                        .into_any_element()
                })
                .collect()
        });

    let right_col = {
        let base = if stack_bottom {
            div().w_full().flex_shrink_0()
        } else {
            div().flex_1().min_w_0()
        };
        base.flex().flex_col().gap(px(10.0))
    }
        // Key Imports
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .bg(c(t.bg_panel))
                .border_1()
                .border_color(c(t.border))
                .rounded(px(4.0))
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(PANE_HEADER_H_PX))
                        .px(px(10.0))
                        .bg(c(t.bg_surface))
                        .border_b_1()
                        .border_color(c(t.border))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(t.text_primary))
                                .child("Key Imports"),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(format!("{imp_count} total")),
                        ),
                )
                .children(if summary.top_imports.is_empty() {
                    vec![
                        div()
                            .px(px(10.0))
                            .py(px(10.0))
                            .font_family(theme::FONT_UI)
                            .text_size(px(11.0))
                            .text_color(c(t.text_muted))
                            .child("No dynamic imports")
                            .into_any_element(),
                    ]
                } else {
                    summary
                        .top_imports
                        .iter()
                        .enumerate()
                        .map(|(i, (va, name, lib, is_delayed))| {
                            let va = *va;
                            let row_bg = if i % 2 == 1 {
                                c(t.bg_row_alt)
                            } else {
                                c(t.bg_panel)
                            };
                            let mut row = div()
                                .id(("ov-imp", i))
                                .h(px(VIEW_ROW_H_PX))
                                .px(px(10.0))
                                .bg(row_bg)
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5));

                            if va != 0 {
                                row = row
                                    .cursor_pointer()
                                    .hover(|s| s.bg(c(t.bg_hover)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _ev, _w, cx| {
                                            let is_code = this.state.analysis.as_ref().is_some_and(
                                                |a| {
                                                    a.function_at(va).is_some()
                                                        || a.image.sections.iter().any(|sec| {
                                                            sec.executable
                                                                && va >= sec.va
                                                                && va < sec.va.saturating_add(sec.size)
                                                        })
                                                },
                                            );
                                            this.state.view_mode = if is_code {
                                                ViewMode::Split
                                            } else {
                                                ViewMode::Hex
                                            };
                                            this.jump_to_va(va, true, cx);
                                        }),
                                    );
                            }

                            row.child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .pr(px(4.0))
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(if va != 0 {
                                        c(t.text_primary)
                                    } else {
                                        c(t.text_secondary)
                                    })
                                    .child(name.clone()),
                            )
                            .children((*is_delayed).then(|| {
                                div()
                                    .flex_shrink_0()
                                    .px(px(3.0))
                                    .rounded(px(2.0))
                                    .bg(ca(t.status_warn, 0x1A))
                                    .text_size(px(8.5))
                                    .text_color(c(t.status_warn))
                                    .child("DLY")
                            }))
                            .child(
                                div()
                                    .max_w(px(118.0))
                                    .flex_shrink_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_size(px(9.5))
                                    .text_color(c(t.text_muted))
                                    .child(lib.clone()),
                            )
                            .into_any_element()
                        })
                        .collect()
                }),
        )
        // High-signal Strings
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .bg(c(t.bg_panel))
                .border_1()
                .border_color(c(t.border))
                .rounded(px(4.0))
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(PANE_HEADER_H_PX))
                        .px(px(10.0))
                        .bg(c(t.bg_surface))
                        .border_b_1()
                        .border_color(c(t.border))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(t.text_primary))
                                .child("Referenced Strings"),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(format!("{str_count} total")),
                        ),
                )
                .children(if summary.top_strings.is_empty() {
                    vec![
                        div()
                            .px(px(10.0))
                            .py(px(10.0))
                            .font_family(theme::FONT_UI)
                            .text_size(px(11.0))
                            .text_color(c(t.text_muted))
                            .child("No strings extracted")
                            .into_any_element(),
                    ]
                } else {
                    summary
                        .top_strings
                        .iter()
                        .enumerate()
                        .map(|(i, (va, preview, xrefs))| {
                            let va = *va;
                            let row_bg = if i % 2 == 1 {
                                c(t.bg_row_alt)
                            } else {
                                c(t.bg_panel)
                            };
                            div()
                                .id(("ov-str", i))
                                .h(px(VIEW_ROW_H_PX))
                                .px(px(10.0))
                                .bg(row_bg)
                                .flex()
                                .items_center()
                                .gap(px(7.0))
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
                                        .w(px(list_va_w))
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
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
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_muted))
                                        .child(format!("{xrefs}x")),
                                )
                                .into_any_element()
                        })
                        .collect()
                }),
        );

    let bottom_grid = if stack_bottom {
        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(left_funcs_card)
            .child(right_col)
    } else {
        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .items_start()
            .gap(px(10.0))
            .child(left_funcs_card)
            .child(right_col)
    };

    div()
        .id("overview-scroll")
        .flex_1()
        .min_w_0()
        .min_h_0()
        .w_full()
        .h_full()
        .overflow_y_scroll()
        .bg(c(t.bg_base))
        .child(
            div()
                .w_full()
                .p(px(12.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                // 1. Binary Header, Metadata Strip & Format-Aware Mitigations Matrix
                .child(
                    div()
                        .w_full()
                        .flex_shrink_0()
                        .bg(c(t.bg_panel))
                        .border_1()
                        .border_color(c(t.border))
                        .rounded(px(4.0))
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .h(px(PANE_HEADER_H_PX))
                                .flex_shrink_0()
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
                                .flex_1()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(10.5))
                                        .text_color(c(t.text_secondary))
                                        .child("Image"),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(theme::FONT_MONO)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(11.5))
                                        .text_color(c(t.accent))
                                        .child(file_name),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .text_color(c(t.text_muted))
                                        .child(file_path),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(format!("{analysis_ms} ms")),
                        ),
                )
                .child(
                    div()
                        .w_full()
                        .flex_shrink_0()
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
                                .px(px(5.0))
                                .py(px(1.0))
                                .mx(px(-5.0))
                                .my(px(-1.0))
                                .rounded(px(4.0))
                                .flex()
                                .flex_col()
                                .gap(px(1.0))
                                .cursor_pointer()
                                .hover(|s| s.bg(ca(t.accent, 0x1F)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        this.state.view_mode = ViewMode::Split;
                                        this.jump_to_va(entry_va, true, cx);
                                    }),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_size(px(9.0))
                                        .text_color(c(t.text_muted))
                                        .child("ENTRY"),
                                )
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(11.5))
                                        .text_color(c(t.accent))
                                        .child(format!("0x{}", format_compact_va(entry_va))),
                                ),
                        )
                        .child(meta_kv(t, "BASE", &format!("0x{}", format_compact_va(image_base))))
                        .child(meta_kv(t, "ENTROPY", &format!("{overall_entropy:.3}")))
                        .child(meta_kv(t, "FUNCTIONS", &fn_count.to_string()))
                        .child(meta_kv(t, "EXPORTS", &exp_count.to_string()))
                        .child(meta_kv(t, "IMPORTS", &imp_count.to_string()))
                        .child(meta_kv(t, "STRINGS", &str_count.to_string()))
                        .child(meta_kv(t, "XREFS", &summary.total_xrefs.to_string()))
                        .children(
                            (reloc_count > 0).then(|| meta_kv(t, "RELOCS", &reloc_count.to_string())),
                        )
                        .children(
                            (tls_count > 0).then(|| meta_kv(t, "TLS", &tls_count.to_string())),
                        )
                        .children(
                            (rich_count > 0).then(|| meta_kv(t, "RICH", &rich_count.to_string())),
                        )
                        .children(
                            build_id
                                .as_deref()
                                .map(|bid| meta_kv(t, "BUILD ID", &truncate_str(bid, 20))),
                        ),
                )
                .child(mitigations_row),
        )
        // 2. Section Table & Shannon Entropy Profile (with proportionally aligned axis ticks!)
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .bg(c(t.bg_panel))
                .border_1()
                .border_color(c(t.border))
                .rounded(px(4.0))
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(
                    div()
                        .h(px(PANE_HEADER_H_PX))
                        .flex_shrink_0()
                        .px(px(10.0))
                        .bg(c(t.bg_surface))
                        .border_b_1()
                        .border_color(c(t.border))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .min_w_0()
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(10.5))
                                        .text_color(c(t.text_primary))
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .child("Sections & Shannon Entropy"),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_muted))
                                        .child(format!("{} sections", summary.sections.len())),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(if summary.has_high_entropy {
                                    c(t.status_err)
                                } else {
                                    c(t.text_muted)
                                })
                                .child("threshold > 7.20 = packed"),
                        ),
                )
                .child(
                    div()
                        .h(px(20.0))
                        .flex_shrink_0()
                        .px(px(8.0))
                        .bg(c(t.bg_base))
                        .border_b_1()
                        .border_color(c(t.border_subtle))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(9.0))
                        .text_color(c(t.text_muted))
                        .child(div().w(px(104.0)).flex_shrink_0().child("SECTION"))
                        .child(div().w(px(sec_va_w)).flex_shrink_0().child("VA"))
                        .child(div().w(px(sec_off_w)).flex_shrink_0().child("OFFSET"))
                        .child(div().w(px(54.0)).flex_shrink_0().child("SIZE"))
                        .child(div().w(px(28.0)).flex_shrink_0().child("PERM"))
                        // Exact proportional entropy axis: 0.0 @ 0%, 4.0 @ 50%, 7.2 @ 90%, 8.0 @ 100%
                        .child(
                            div()
                                .relative()
                                .flex_1()
                                .min_w(px(84.0))
                                .h_full()
                                .overflow_hidden()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(8.5))
                                .child(
                                    div()
                                        .absolute()
                                        .left(px(0.0))
                                        .top(px(4.0))
                                        .child("0.0"),
                                )
                                .child(
                                    div()
                                        .absolute()
                                        .left(gpui::relative(0.50))
                                        .ml(px(-8.0))
                                        .top(px(4.0))
                                        .child("4.0"),
                                )
                                .child(
                                    div()
                                        .absolute()
                                        .left(gpui::relative(0.90))
                                        .ml(px(-14.0))
                                        .top(px(4.0))
                                        .text_color(ca(t.status_err, 0xCC))
                                        .child("7.2"),
                                )
                                .child(
                                    div()
                                        .absolute()
                                        .right(px(0.0))
                                        .top(px(4.0))
                                        .child("8"),
                                ),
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
                .children(if summary.sections.is_empty() {
                    vec![
                        div()
                            .px(px(10.0))
                            .py(px(10.0))
                            .font_family(theme::FONT_UI)
                            .text_size(px(11.0))
                            .text_color(c(t.text_muted))
                            .child("No sections present")
                            .into_any_element(),
                    ]
                } else {
                    summary
                        .sections
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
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
                                .h(px(VIEW_ROW_H_PX))
                                .flex_shrink_0()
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
                                        this.state.view_mode = if is_exec {
                                            ViewMode::Split
                                        } else {
                                            ViewMode::Hex
                                        };
                                        this.jump_to_va(sva, true, cx);
                                    }),
                                )
                                .child(
                                    div()
                                        .w(px(104.0))
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_color(if is_exec {
                                            c(t.accent)
                                        } else {
                                            c(t.text_primary)
                                        })
                                        .child(s.name.clone()),
                                )
                                .child(
                                    div()
                                        .w(px(sec_va_w))
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_size(px(10.0))
                                        .text_color(c(t.syn_address))
                                        .child(format_compact_va(s.va)),
                                )
                                .child(
                                    div()
                                        .w(px(sec_off_w))
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_size(px(10.0))
                                        .text_color(c(t.text_muted))
                                        .child(format_compact_va(s.file_offset)),
                                )
                                .child(
                                    div()
                                        .w(px(54.0))
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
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
                                        .min_w(px(84.0))
                                        .h(px(7.0))
                                        .rounded(px(2.0))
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
                                        // 4.0 / 8.0 = 50% reference hairline
                                        .child(
                                            div()
                                                .absolute()
                                                .left(gpui::relative(0.50))
                                                .top(px(0.0))
                                                .w(px(1.0))
                                                .h_full()
                                                .bg(ca(t.border, 0x55)),
                                        )
                                        // 7.20 / 8.0 = 90% threshold hairline
                                        .child(
                                            div()
                                                .absolute()
                                                .left(gpui::relative(0.90))
                                                .top(px(0.0))
                                                .w(px(1.0))
                                                .h_full()
                                                .bg(ca(t.status_err, 0x99)),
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
                                .into_any_element()
                        })
                        .collect()
                }),
        )
        // 3. Bottom Two-Column Technical Summary Grids (stacks vertically when narrow)
        .child(bottom_grid),
        )
        .into_any_element()
}

fn build_mitigations_strip(
    t: &ThemePalette,
    format: BinaryFormat,
    sec: &void_reverse::core::types::SecurityFlags,
) -> gpui::AnyElement {
    let mut cells: Vec<(&'static str, &'static str, u32)> = Vec::with_capacity(7);
    match format {
        BinaryFormat::Pe64 => {
            cells.push((
                "ASLR",
                if sec.aslr { "ON" } else { "OFF" },
                if sec.aslr { t.status_ok } else { t.text_muted },
            ));
            cells.push((
                "HIGH-ENT",
                if sec.high_entropy_va { "ON" } else { "OFF" },
                if sec.high_entropy_va {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "DEP / NX",
                if sec.nx { "ON" } else { "OFF" },
                if sec.nx { t.status_ok } else { t.status_err },
            ));
            cells.push((
                "CFG",
                if sec.cfg { "ON" } else { "OFF" },
                if sec.cfg { t.status_ok } else { t.text_muted },
            ));
            cells.push((
                "GS / CANARY",
                if sec.stack_canary { "ON" } else { "OFF" },
                if sec.stack_canary {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "SIGNED",
                if sec.authenticode { "YES" } else { "NO" },
                if sec.authenticode {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "SYMBOLS",
                if sec.stripped { "STRIP" } else { "PRESENT" },
                if sec.stripped {
                    t.status_warn
                } else {
                    t.status_ok
                },
            ));
        }
        BinaryFormat::Pe32 => {
            cells.push((
                "ASLR",
                if sec.aslr { "ON" } else { "OFF" },
                if sec.aslr { t.status_ok } else { t.text_muted },
            ));
            cells.push((
                "DEP / NX",
                if sec.nx { "ON" } else { "OFF" },
                if sec.nx { t.status_ok } else { t.status_err },
            ));
            cells.push((
                "SAFESEH",
                if sec.safe_seh { "ON" } else { "OFF" },
                if sec.safe_seh {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "CFG",
                if sec.cfg { "ON" } else { "OFF" },
                if sec.cfg { t.status_ok } else { t.text_muted },
            ));
            cells.push((
                "GS / CANARY",
                if sec.stack_canary { "ON" } else { "OFF" },
                if sec.stack_canary {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "SIGNED",
                if sec.authenticode { "YES" } else { "NO" },
                if sec.authenticode {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "SYMBOLS",
                if sec.stripped { "STRIP" } else { "PRESENT" },
                if sec.stripped {
                    t.status_warn
                } else {
                    t.status_ok
                },
            ));
        }
        BinaryFormat::Elf64 | BinaryFormat::Elf32 => {
            let (relro_val, relro_col) = match sec.relro {
                RelroLevel::Full => ("FULL", t.status_ok),
                RelroLevel::Partial => ("PARTIAL", t.status_warn),
                RelroLevel::None => ("NONE", t.text_muted),
            };
            cells.push((
                "PIE",
                if sec.pie { "ON" } else { "OFF" },
                if sec.pie { t.status_ok } else { t.text_muted },
            ));
            cells.push((
                "NX",
                if sec.nx { "ON" } else { "OFF" },
                if sec.nx { t.status_ok } else { t.status_err },
            ));
            cells.push(("RELRO", relro_val, relro_col));
            cells.push((
                "CANARY",
                if sec.stack_canary { "ON" } else { "OFF" },
                if sec.stack_canary {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "FORTIFY",
                if sec.fortify { "ON" } else { "OFF" },
                if sec.fortify {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "SYMBOLS",
                if sec.stripped { "STRIP" } else { "PRESENT" },
                if sec.stripped {
                    t.status_warn
                } else {
                    t.status_ok
                },
            ));
        }
        BinaryFormat::MachO64 | BinaryFormat::MachO32 => {
            cells.push((
                "PIE",
                if sec.pie { "ON" } else { "OFF" },
                if sec.pie { t.status_ok } else { t.text_muted },
            ));
            cells.push((
                "NX",
                if sec.nx { "ON" } else { "OFF" },
                if sec.nx { t.status_ok } else { t.status_err },
            ));
            cells.push((
                "CANARY",
                if sec.stack_canary { "ON" } else { "OFF" },
                if sec.stack_canary {
                    t.status_ok
                } else {
                    t.text_muted
                },
            ));
            cells.push((
                "SYMBOLS",
                if sec.stripped { "STRIP" } else { "PRESENT" },
                if sec.stripped {
                    t.status_warn
                } else {
                    t.status_ok
                },
            ));
        }
        BinaryFormat::Raw | BinaryFormat::Unknown => {
            return div()
                .w_full()
                .flex_shrink_0()
                .px(px(10.0))
                .py(px(5.0))
                .bg(c(t.bg_base))
                .font_family(theme::FONT_UI)
                .text_size(px(10.0))
                .text_color(c(t.text_muted))
                .child("Raw binary — container mitigation metadata unavailable")
                .into_any_element();
        }
    }

    div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .items_start()
        .bg(c(t.bg_base))
        .children(
            cells
                .into_iter()
                .enumerate()
                .map(|(i, (name, status, col))| mitigation_cell(t, name, status, col, i > 0)),
        )
        .into_any_element()
}

fn render_welcome_view(
    ws: &VoidWorkspace,
    t: &ThemePalette,
    center_w: f32,
    center_h: f32,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let shortcuts: [(&str, &str); 10] = [
        ("Ctrl+O", "Open binary (ELF / PE / Mach-O)"),
        ("G", "Go to virtual address or symbol"),
        ("X", "Cross-references popup"),
        ("N", "Rename function or symbol"),
        ("Y", "Edit prototype or local type"),
        (";", "Add or edit inline comment"),
        ("Tab", "Switch Disasm / Pseudo-C"),
        ("Space", "Toggle Control-Flow Graph"),
        ("Alt+B", "AOB / byte pattern search"),
        ("Ctrl+P", "Command palette"),
    ];

    let version_str = format!("v{}", ws.current_update_version());
    let single_col = center_w < 540.0;

    let mut card = div()
        .w_full()
        .max_w(px(580.0))
        .min_w_0()
        .flex_shrink_0()
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(6.0))
        .overflow_hidden()
        .flex()
        .flex_col()
        // Restrained workstation header (single icon, proper weight hierarchy, zero template stripe)
        .child(
            div()
                .px(px(20.0))
                .py(px(16.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .flex()
                        .items_center()
                        .gap(px(12.0))
                        .child(
                            div()
                                .w(px(34.0))
                                .h(px(34.0))
                                .flex_shrink_0()
                                .rounded(px(7.0))
                                .overflow_hidden()
                                .border_1()
                                .border_color(ca(t.border, 0xCC))
                                .child(img(app_icon_image()).size_full()),
                        )
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .items_center()
                                        .gap(px(7.0))
                                        .child(
                                            div()
                                                .font_family(theme::FONT_UI)
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_size(px(15.5))
                                                .text_color(c(t.text_primary))
                                                .child("Void-Reverse"),
                                        )
                                        .child(
                                            div()
                                                .px(px(5.0))
                                                .py(px(1.0))
                                                .rounded(px(3.0))
                                                .bg(c(t.bg_elevated))
                                                .border_1()
                                                .border_color(c(t.border_subtle))
                                                .font_family(theme::FONT_MONO)
                                                .text_size(px(9.5))
                                                .text_color(c(t.text_muted))
                                                .child(version_str),
                                        ),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .min_w_0()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.0))
                                        .text_color(c(t.text_muted))
                                        .child("ELF · PE · Mach-O · x86 · x64 · ARM64 · ARM32"),
                                ),
                        ),
                ),
        )
        // Action buttons (wrap safely on narrow viewports)
        .child(
            div()
                .px(px(20.0))
                .py(px(14.0))
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("ov-open-btn")
                        .h(px(32.0))
                        .px(px(14.0))
                        .rounded(px(5.0))
                        .bg(c(PRIMARY_BLUE_BG))
                        .border_1()
                        .border_color(ca(PRIMARY_BLUE_BORDER, 0x66))
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(12.0))
                        .text_color(c(0xFFFFFF))
                        .cursor_pointer()
                        .hover(|s| s.bg(c(PRIMARY_BLUE_HOVER)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| this.open_binary_dialog(cx)),
                        )
                        .child("Open Binary")
                        .child(
                            div()
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(px(3.0))
                                .bg(ca(0xFFFFFF, 0x22))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(ca(0xFFFFFF, 0xE6))
                                .child("Ctrl+O"),
                        ),
                )
                .child(
                    div()
                        .id("ov-load-proj-btn")
                        .h(px(32.0))
                        .px(px(12.0))
                        .rounded(px(5.0))
                        .bg(c(t.bg_elevated))
                        .border_1()
                        .border_color(c(t.border))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(12.0))
                        .text_color(c(t.text_primary))
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| this.load_project_dialog(cx)),
                        )
                        .child("Load Project")
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child(".vrev / .voidproj"),
                        ),
                ),
        );

    if !ws.state.recent_files.is_empty() {
        card = card.child(
            div()
                .px(px(20.0))
                .py(px(12.0))
                .border_b_1()
                .border_color(c(t.border_subtle))
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(10.5))
                        .text_color(c(t.text_secondary))
                        .child("Recent Targets"),
                )
                .children(ws.state.recent_files.iter().enumerate().map(|(i, r)| {
                    let p = r.path.clone();
                    div()
                        .id(("recent-bin", i))
                        .h(px(26.0))
                        .px(px(8.0))
                        .rounded(px(4.0))
                        .bg(c(t.bg_surface))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .font_family(theme::FONT_MONO)
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)).border_color(c(t.border)))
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
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(r.path.clone()),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(9.5))
                                .text_color(c(t.text_secondary))
                                .child(r.summary.clone()),
                        )
                })),
        );
    }

    let kb_grid = if single_col {
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(shortcut_col(t, &shortcuts))
    } else {
        div()
            .w_full()
            .min_w_0()
            .flex()
            .gap(px(18.0))
            .child(shortcut_col(t, &shortcuts[..5]))
            .child(shortcut_col(t, &shortcuts[5..]))
    };

    card = card.child(
        div()
            .px(px(20.0))
            .py(px(13.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .font_family(theme::FONT_UI)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(10.5))
                    .text_color(c(t.text_secondary))
                    .child("Keybindings"),
            )
            .child(kb_grid),
    );

    div()
        .id("overview-empty")
        .flex_1()
        .min_w_0()
        .min_h_0()
        .w_full()
        .h_full()
        .overflow_y_scroll()
        .bg(c(t.bg_base))
        .child(
            div()
                .w_full()
                .min_h(px(center_h))
                .pt(px(24.0))
                .pb(px(36.0))
                .px(px(24.0))
                .flex()
                .items_center()
                .justify_center()
                .child(card),
        )
}

fn shortcut_col(
    t: &ThemePalette,
    items: &[(&'static str, &'static str)],
) -> impl IntoElement + use<> {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(5.0))
        .children(items.iter().map(|(k, desc)| {
            div()
                .min_w_0()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .w(px(54.0))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .child(
                            div()
                                .px(px(5.0))
                                .py(px(1.5))
                                .rounded(px(3.0))
                                .bg(c(t.bg_surface))
                                .border_1()
                                .border_color(c(t.border))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_primary))
                                .whitespace_nowrap()
                                .child(*k),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.0))
                        .text_color(c(t.text_secondary))
                        .child(*desc),
                )
        }))
}

fn meta_kv(t: &ThemePalette, k: &'static str, v: &str) -> impl IntoElement + use<> {
    div()
        .flex()
        .flex_col()
        .gap(px(1.0))
        .child(
            div()
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(9.0))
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
    let mut cell = div().flex_1().min_w_0().flex().flex_col();
    if left_border {
        cell = cell.border_l_1().border_color(c(t.border_subtle));
    }
    cell.child(div().h(px(2.0)).w_full().bg(c(col))).child(
        div()
            .px(px(6.0))
            .py(px(5.0))
            .flex()
            .flex_col()
            .items_center()
            .gap(px(1.0))
            .overflow_hidden()
            .whitespace_nowrap()
            .child(
                div()
                    .font_family(theme::FONT_UI)
                    .font_weight(FontWeight::MEDIUM)
                    .text_size(px(8.5))
                    .text_color(c(t.text_muted))
                    .child(name),
            )
            .child(
                div()
                    .font_family(theme::FONT_MONO)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(10.0))
                    .text_color(c(col))
                    .child(status),
            ),
    )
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
        out.push('\u{2026}');
        out
    }
}

fn escape_preview(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars + 4));
    let mut n = 0usize;
    for ch in s.chars() {
        if n >= max_chars {
            out.push('\u{2026}');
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
