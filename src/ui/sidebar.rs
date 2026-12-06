use std::ops::Range;
use std::sync::Arc;

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled,
    Window, div, prelude::FluentBuilder, px, uniform_list,
};
use rustc_hash::FxHashSet;

use crate::ui::state::{SidebarTab, SortField, ViewMode, WorkspaceState};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

#[derive(Clone, Copy)]
enum ImportRef {
    Regular(usize),
    Delayed(usize),
}

fn compact_tab_label(tab: SidebarTab, narrow: bool) -> &'static str {
    if !narrow {
        return tab.label();
    }
    match tab {
        SidebarTab::Functions => "Fn",
        SidebarTab::Exports => "Exp",
        SidebarTab::Imports => "Imp",
        SidebarTab::Strings => "Str",
        SidebarTab::Sections => "Sec",
        SidebarTab::Types => "Typ",
        SidebarTab::Names => "Sym",
    }
}

fn sort_fields_for_tab(tab: SidebarTab) -> &'static [SortField] {
    match tab {
        SidebarTab::Functions | SidebarTab::Exports | SidebarTab::Strings => &[
            SortField::Va,
            SortField::Name,
            SortField::Size,
            SortField::Xrefs,
        ],
        SidebarTab::Imports => &[SortField::Va, SortField::Name, SortField::Xrefs],
        SidebarTab::Sections => &[SortField::Va, SortField::Name, SortField::Size],
        SidebarTab::Types => &[SortField::Name, SortField::Size],
        SidebarTab::Names => &[SortField::Va, SortField::Name],
    }
}

fn compute_filtered_imports(s: &WorkspaceState) -> Arc<Vec<ImportRef>> {
    let Some(a) = &s.analysis else {
        return Arc::new(Vec::new());
    };
    let regular_len = a.image.imports.len();
    let already_has_delayed = s
        .filtered_import_indices
        .iter()
        .any(|&idx| idx >= regular_len);

    if already_has_delayed || a.image.delayed_imports.is_empty() {
        let refs = s
            .filtered_import_indices
            .iter()
            .filter_map(|&idx| {
                if idx < regular_len {
                    Some(ImportRef::Regular(idx))
                } else {
                    let di = idx - regular_len;
                    (di < a.image.delayed_imports.len()).then_some(ImportRef::Delayed(di))
                }
            })
            .collect();
        return Arc::new(refs);
    }

    let q = s.sidebar_filter.value.trim().to_ascii_lowercase();
    let hex_q = q.trim_start_matches("0x");
    let mut out: Vec<ImportRef> = s
        .filtered_import_indices
        .iter()
        .copied()
        .filter(|&i| i < regular_len)
        .map(ImportRef::Regular)
        .collect();

    for (di, sym) in a.image.delayed_imports.iter().enumerate() {
        if q.is_empty() {
            out.push(ImportRef::Delayed(di));
        } else {
            let name = sym.name.to_ascii_lowercase();
            let lib = sym.library.as_deref().unwrap_or("").to_ascii_lowercase();
            let va_hex = format!("{:x}", sym.va);
            if name.contains(&q) || lib.contains(&q) || (!hex_q.is_empty() && va_hex.contains(hex_q))
            {
                out.push(ImportRef::Delayed(di));
            }
        }
    }

    let sort_field = s.sort_field;
    let sort_asc = s.sort_asc;
    let sym_of = |r: ImportRef| match r {
        ImportRef::Regular(i) => &a.image.imports[i],
        ImportRef::Delayed(i) => &a.image.delayed_imports[i],
    };
    out.sort_by(|&ra, &rb| {
        let sa = sym_of(ra);
        let sb = sym_of(rb);
        let va_a = s.plt_by_name.get(&sa.name).copied().unwrap_or(sa.va);
        let va_b = s.plt_by_name.get(&sb.name).copied().unwrap_or(sb.va);
        let ord = match sort_field {
            SortField::Va => va_a.cmp(&va_b),
            SortField::Size => sa.size.cmp(&sb.size),
            SortField::Xrefs => a
                .xrefs_to
                .get(&va_a)
                .map_or(0, Vec::len)
                .cmp(&a.xrefs_to.get(&va_b).map_or(0, Vec::len)),
            SortField::Name => sa
                .name
                .to_ascii_lowercase()
                .cmp(&sb.name.to_ascii_lowercase()),
        };
        if sort_asc { ord } else { ord.reverse() }
    });
    Arc::new(out)
}

fn compute_filtered_sections(s: &WorkspaceState) -> Arc<Vec<usize>> {
    let Some(a) = &s.analysis else {
        return Arc::new(Vec::new());
    };
    let q = s.sidebar_filter.value.trim().to_ascii_lowercase();
    let hex_q = q.trim_start_matches("0x");
    let mut out: Vec<usize> = a
        .image
        .sections
        .iter()
        .enumerate()
        .filter_map(|(i, sec)| {
            if q.is_empty() {
                return Some(i);
            }
            let name = sec.name.to_ascii_lowercase();
            let va_hex = format!("{:x}", sec.va);
            (name.contains(&q) || (!hex_q.is_empty() && va_hex.contains(hex_q))).then_some(i)
        })
        .collect();

    let sf = s.sort_field;
    let asc = s.sort_asc;
    out.sort_by(|&ia, &ib| {
        let sa = &a.image.sections[ia];
        let sb = &a.image.sections[ib];
        let ord = match sf {
            SortField::Va | SortField::Xrefs => sa.va.cmp(&sb.va),
            SortField::Name => sa
                .name
                .to_ascii_lowercase()
                .cmp(&sb.name.to_ascii_lowercase()),
            SortField::Size => sa.size.cmp(&sb.size),
        };
        if asc { ord } else { ord.reverse() }
    });
    Arc::new(out)
}

fn compute_filtered_types(s: &WorkspaceState) -> Arc<Vec<usize>> {
    let q = s.sidebar_filter.value.trim().to_ascii_lowercase();
    let mut out: Vec<usize> = s
        .local_types
        .iter()
        .enumerate()
        .filter_map(|(i, ty)| {
            if q.is_empty() {
                return Some(i);
            }
            let hit = ty.name.to_ascii_lowercase().contains(&q)
                || ty.kind.to_ascii_lowercase().contains(&q)
                || ty
                    .fields
                    .iter()
                    .any(|f| f.name.to_ascii_lowercase().contains(&q));
            hit.then_some(i)
        })
        .collect();

    let sf = s.sort_field;
    let asc = s.sort_asc;
    out.sort_by(|&ia, &ib| {
        let ta = &s.local_types[ia];
        let tb = &s.local_types[ib];
        let ord = match sf {
            SortField::Size => ta.size.cmp(&tb.size),
            _ => ta
                .name
                .to_ascii_lowercase()
                .cmp(&tb.name.to_ascii_lowercase()),
        };
        if asc { ord } else { ord.reverse() }
    });
    Arc::new(out)
}

fn compute_unfiltered_names_total(s: &WorkspaceState) -> usize {
    let Some(a) = &s.analysis else {
        return 0;
    };
    if s.sidebar_filter.value.trim().is_empty() {
        return s.filtered_name_entries.len();
    }
    let mut seen: FxHashSet<u64> = FxHashSet::default();
    for &va in s.annotations.renames.keys() {
        seen.insert(va);
    }
    for sym in &a.image.exports {
        if sym.va != 0 {
            seen.insert(sym.va);
        }
    }
    for f in &a.functions {
        if f.is_import_stub || f.is_export || !f.name.starts_with("sub_") {
            seen.insert(f.va);
        }
    }
    for sym in &a.image.symbols {
        if sym.va != 0 && !sym.name.is_empty() {
            seen.insert(sym.va);
        }
    }
    seen.len().max(s.filtered_name_entries.len())
}

pub fn render_sidebar(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let state = &ws.state;
    let tab = state.sidebar_tab;
    let filter_active = !state.sidebar_filter.value.trim().is_empty();

    let filtered_imports = if tab == SidebarTab::Imports {
        compute_filtered_imports(state)
    } else {
        Arc::new(Vec::new())
    };
    let filtered_sections = if tab == SidebarTab::Sections {
        compute_filtered_sections(state)
    } else {
        Arc::new(Vec::new())
    };
    let filtered_types = if tab == SidebarTab::Types {
        compute_filtered_types(state)
    } else {
        Arc::new(Vec::new())
    };

    let (item_count, total_count, singular, plural) = match tab {
        SidebarTab::Functions => (
            state.filtered_func_indices.len(),
            state.analysis.as_ref().map_or(0, |a| a.functions.len()),
            "function",
            "functions",
        ),
        SidebarTab::Exports => (
            state.filtered_export_indices.len(),
            state.analysis.as_ref().map_or(0, |a| a.image.exports.len()),
            "export",
            "exports",
        ),
        SidebarTab::Imports => (
            filtered_imports.len(),
            state
                .analysis
                .as_ref()
                .map_or(0, |a| a.image.imports.len() + a.image.delayed_imports.len()),
            "import",
            "imports",
        ),
        SidebarTab::Strings => (
            state.filtered_string_indices.len(),
            state.analysis.as_ref().map_or(0, |a| a.strings.len()),
            "string",
            "strings",
        ),
        SidebarTab::Sections => (
            filtered_sections.len(),
            state.analysis.as_ref().map_or(0, |a| a.image.sections.len()),
            "section",
            "sections",
        ),
        SidebarTab::Types => (
            filtered_types.len(),
            state.local_types.len(),
            "type",
            "types",
        ),
        SidebarTab::Names => (
            state.filtered_name_entries.len(),
            compute_unfiltered_names_total(state),
            "name",
            "names",
        ),
    };

    let count_summary = if item_count == total_count && !filter_active {
        theme::pluralize(total_count, singular, plural)
    } else {
        format!("{item_count} / {total_count} {plural}")
    };

    // Respect narrow viewports gently without mutating persisted user width
    let vw: f32 = window.viewport_size().width.into();
    let max_responsive = if vw > 500.0 {
        (vw * 0.34).max(200.0)
    } else {
        520.0
    };
    let width = state.sidebar_width.clamp(200.0, 520.0).min(max_responsive);
    let narrow_tabs = width < 252.0;

    let max_va = state
        .analysis
        .as_ref()
        .map_or(0, |a| {
            state
                .nav_band_max_va
                .max(a.image.image_base)
                .max(a.image.entry_point)
        });
    let va_col_w = if tab == SidebarTab::Types {
        56.0
    } else {
        theme::va_col_width(max_va, false).clamp(62.0, 108.0)
    };
    let right_col_w = match tab {
        SidebarTab::Imports => 58.0,
        SidebarTab::Sections => 38.0,
        SidebarTab::Names => 34.0,
        _ => 48.0,
    };

    let sort_chips = sort_fields_for_tab(tab);
    let active_sort = if sort_chips.contains(&ws.state.sort_field) {
        ws.state.sort_field
    } else {
        sort_chips[0]
    };

    let filter_placeholder = match tab {
        SidebarTab::Functions => "Filter functions or VA...",
        SidebarTab::Exports => "Filter exports or VA...",
        SidebarTab::Imports => "Filter imports or library...",
        SidebarTab::Strings => "Filter strings or VA...",
        SidebarTab::Sections => "Filter sections or VA...",
        SidebarTab::Types => "Filter types or fields...",
        SidebarTab::Names => "Filter symbols or VA...",
    };

    div()
        .w(px(width))
        .flex_shrink_0()
        .h_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(c(t.bg_panel))
        .overflow_hidden()
        // Tab strip (7 uniform tabs, flush underline, responsive narrow labels)
        .child(
            div()
                .flex()
                .items_center()
                .h(px(28.0))
                .flex_shrink_0()
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .children(SidebarTab::ALL.iter().enumerate().map(|(i, &st)| {
                    let active = st == tab;
                    div()
                        .id(("sb-tab", i))
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .px(px(2.0))
                        .overflow_hidden()
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .font_family(theme::FONT_UI)
                        .font_weight(if active {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .bg(if active {
                            c(t.bg_panel)
                        } else {
                            ca(t.bg_surface, 0)
                        })
                        .border_b_2()
                        .border_color(if active {
                            c(t.accent)
                        } else {
                            ca(t.border, 0)
                        })
                        .text_size(px(10.5))
                        .text_color(if active {
                            c(t.text_primary)
                        } else {
                            c(t.text_secondary)
                        })
                        .whitespace_nowrap()
                        .hover(move |s| {
                            s.bg(if active {
                                c(t.bg_panel)
                            } else {
                                c(t.bg_hover)
                            })
                            .text_color(c(t.text_primary))
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                if this.state.sidebar_tab != st {
                                    this.state.sidebar_tab = st;
                                    this.state
                                        .sidebar_scroll
                                        .scroll_to_item(0, gpui::ScrollStrategy::Top);
                                    cx.notify();
                                }
                            }),
                        )
                        .child(compact_tab_label(st, narrow_tabs))
                })),
        )
        // Filter + Count + Tab-tailored Sort strip
        .child(
            div()
                .flex()
                .flex_col()
                .flex_shrink_0()
                .gap(px(5.0))
                .p(px(6.0))
                .bg(c(t.bg_panel))
                .border_b_1()
                .border_color(c(t.border))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(div().flex_1().min_w_0().child(
                            ws.state.sidebar_filter.render_interactive(
                                "sidebar-filter-input",
                                Some(filter_placeholder.to_string()),
                                window,
                                cx,
                                |this, click_x, shift, window, cx| {
                                    this.state.sidebar_filter.focus.focus(window);
                                    this.state
                                        .sidebar_filter
                                        .set_cursor_from_click_x(click_x, shift);
                                    cx.notify();
                                },
                            ),
                        ))
                        .when(filter_active, |d| {
                            d.child(
                                div()
                                    .id("sb-filter-clear")
                                    .w(px(22.0))
                                    .h(px(22.0))
                                    .flex_shrink_0()
                                    .rounded(px(theme::RADIUS_CONTROL))
                                    .bg(c(t.bg_surface))
                                    .border_1()
                                    .border_color(c(t.border_subtle))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(|s| s.bg(c(t.bg_hover)).border_color(c(t.border)))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.state.sidebar_filter.clear();
                                            this.state.recompute_sidebar_filter();
                                            cx.notify();
                                        }),
                                    )
                                    .child(theme::render_close_x_glyph(8.0, t.text_secondary)),
                            )
                        }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(4.0))
                        .child(
                            div()
                                .min_w_0()
                                .flex_1()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(theme::truncate_ellipsis(&count_summary, 22)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .gap(px(2.0))
                                .children(sort_chips.iter().enumerate().map(|(i, &sf)| {
                                    let active = active_sort == sf;
                                    let arrow = if active {
                                        if ws.state.sort_asc { " \u{2191}" } else { " \u{2193}" }
                                    } else {
                                        ""
                                    };
                                    div()
                                        .id(("sb-sort", i))
                                        .px(px(5.0))
                                        .py(px(1.5))
                                        .rounded(px(theme::RADIUS_CONTROL))
                                        .cursor_pointer()
                                        .font_family(theme::FONT_UI)
                                        .font_weight(if active {
                                            FontWeight::MEDIUM
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_size(px(9.5))
                                        .bg(if active {
                                            c(t.accent_dim)
                                        } else {
                                            ca(t.bg_surface, 0)
                                        })
                                        .text_color(if active {
                                            c(t.accent)
                                        } else {
                                            c(t.text_muted)
                                        })
                                        .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _ev, _w, cx| {
                                                if this.state.sort_field == sf {
                                                    this.state.sort_asc = !this.state.sort_asc;
                                                } else {
                                                    this.state.sort_field = sf;
                                                    this.state.sort_asc = true;
                                                }
                                                this.state.recompute_sidebar_filter();
                                                cx.notify();
                                            }),
                                        )
                                        .child(format!("{}{arrow}", sf.label()))
                                })),
                        ),
                ),
        )
        // Column Header (identical column widths to virtualized rows)
        .child(render_column_header(tab, va_col_w, right_col_w))
        // Virtualized list / clean empty state with Clear Filter button
        .child(if item_count == 0 {
            let has_context = ws.state.analysis.is_some() || tab == SidebarTab::Types;
            div()
                .flex_1()
                .min_h_0()
                .px(px(16.0))
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(8.0))
                .font_family(theme::FONT_UI)
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(c(t.text_muted))
                        .child(if !has_context {
                            "No binary loaded"
                        } else if filter_active {
                            "No matching items"
                        } else {
                            "No items in this section"
                        }),
                )
                .when(has_context && filter_active, |d| {
                    d.child(
                        div()
                            .id("sb-empty-clear-filter")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(theme::RADIUS_CONTROL))
                            .bg(c(t.bg_elevated))
                            .border_1()
                            .border_color(c(t.border))
                            .text_size(px(10.5))
                            .text_color(c(t.text_primary))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(t.bg_hover)).border_color(c(t.border_active)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.state.sidebar_filter.clear();
                                    this.state.recompute_sidebar_filter();
                                    cx.notify();
                                }),
                            )
                            .child("Clear filter"),
                    )
                })
                .into_any_element()
        } else {
            let scroll = ws.state.sidebar_scroll.clone();
            let entity = cx.entity().clone();
            let row_ctx = SidebarRowLayout {
                panel_width: width,
                va_col_w,
                right_col_w,
                filtered_imports,
                filtered_sections,
                filtered_types,
            };
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .child(
                    uniform_list("sidebar-list", item_count, move |range: Range<usize>, _w, cx| {
                        let mut rows = Vec::with_capacity(range.len());
                        let ws_ref = entity.read(cx);
                        let s = &ws_ref.state;
                        for idx in range {
                            rows.push(render_sidebar_row(s, idx, &row_ctx, &entity));
                        }
                        rows
                    })
                    .track_scroll(scroll)
                    .size_full(),
                )
                .into_any_element()
        })
}

struct SidebarRowLayout {
    panel_width: f32,
    va_col_w: f32,
    right_col_w: f32,
    filtered_imports: Arc<Vec<ImportRef>>,
    filtered_sections: Arc<Vec<usize>>,
    filtered_types: Arc<Vec<usize>>,
}

fn render_column_header(tab: SidebarTab, va_col_w: f32, right_col_w: f32) -> impl IntoElement {
    let t = theme::p();
    let (c1, c2, c3) = match tab {
        SidebarTab::Functions => ("Address", "Name", "Size"),
        SidebarTab::Exports => ("Address", "Export", "Size"),
        SidebarTab::Imports => ("Thunk", "Import", "Library"),
        SidebarTab::Strings => ("Address", "Literal", "XREFs"),
        SidebarTab::Sections => ("Address", "Section", "Ent"),
        SidebarTab::Types => ("Kind", "Type Name", "Size"),
        SidebarTab::Names => ("Address", "Symbol", "Tag"),
    };
    div()
        .h(px(21.0))
        .flex_shrink_0()
        .w_full()
        .px(px(8.0))
        .bg(c(t.bg_surface))
        .border_b_1()
        .border_color(c(t.border_subtle))
        .flex()
        .items_center()
        .gap(px(5.0))
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(9.5))
        .text_color(c(t.text_muted))
        .child(div().w(px(va_col_w)).flex_shrink_0().child(c1))
        .child(div().flex_1().min_w_0().child(c2))
        .child(div().w(px(right_col_w)).flex_shrink_0().text_right().child(c3))
}

fn render_sidebar_row(
    s: &WorkspaceState,
    idx: usize,
    layout: &SidebarRowLayout,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::AnyElement {
    let t = theme::p();
    let right_max_chars = ((layout.right_col_w / 5.4).floor() as usize).max(4);

    // Types tab works even without a binary loaded (with filtering + sorting!)
    if s.sidebar_tab == SidebarTab::Types {
        let Some(&orig_idx) = layout.filtered_types.get(idx) else {
            return div().h(px(22.0)).into_any_element();
        };
        let Some(ty) = s.local_types.get(orig_idx) else {
            return div().h(px(22.0)).into_any_element();
        };
        let selected = s.view_mode == ViewMode::Types && s.selected_type_index == orig_idx;
        let bg = if selected {
            c(t.bg_selected)
        } else if idx % 2 == 1 {
            c(t.bg_row_alt)
        } else {
            c(t.bg_panel)
        };
        let name_px = (layout.panel_width - layout.va_col_w - layout.right_col_w - 30.0).max(32.0);
        let name_max_chars = ((name_px / 6.1).floor() as usize).max(5);
        let e_click = entity.clone();
        return div()
            .id(("sb-type-row", idx))
            .h(px(22.0))
            .w_full()
            .px(px(6.0))
            .flex()
            .items_center()
            .gap(px(5.0))
            .bg(bg)
            .border_l_2()
            .border_color(if selected {
                c(t.accent)
            } else {
                ca(t.border, 0)
            })
            .overflow_hidden()
            .cursor_pointer()
            .hover(|st| st.bg(c(t.bg_hover)))
            .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                e_click.update(cx, |this, cx| {
                    this.state.selected_type_index = orig_idx;
                    this.state.view_mode = ViewMode::Types;
                    cx.notify();
                });
            })
            .child(
                div()
                    .w(px(layout.va_col_w))
                    .flex_shrink_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(10.0))
                    .text_color(c(t.syn_keyword))
                    .child(theme::truncate_ellipsis(&ty.kind, 8)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(10.5))
                    .text_color(c(t.syn_type))
                    .child(theme::truncate_ellipsis(&ty.name, name_max_chars)),
            )
            .child(
                div()
                    .w(px(layout.right_col_w))
                    .flex_shrink_0()
                    .text_right()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(9.5))
                    .text_color(c(t.text_muted))
                    .child(format!("0x{:X}", ty.size)),
            )
            .into_any_element();
    }

    let Some(analysis) = &s.analysis else {
        return div().h(px(22.0)).into_any_element();
    };

    let (va, primary, badge, badge_col, sub_right, selected) = match s.sidebar_tab {
        SidebarTab::Functions => {
            let Some(&f_idx) = s.filtered_func_indices.get(idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let Some(f) = analysis.functions.get(f_idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let name = s.display_func_name(f).to_string();
            let (b, bc) = if s.annotations.renames.contains_key(&f.va) {
                ("U", t.accent_warm)
            } else if f.is_export {
                ("E", t.status_ok)
            } else if f.is_import_stub {
                ("P", t.syn_ctrl)
            } else {
                ("", t.text_muted)
            };
            let sel = s.selected_func_va == Some(f.va);
            (
                f.va,
                name,
                b.to_string(),
                bc,
                format_compact_size(f.size),
                sel,
            )
        }
        SidebarTab::Exports => {
            let Some(&e_idx) = s.filtered_export_indices.get(idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let Some(sym) = analysis.image.exports.get(e_idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let name = s.display_symbol_name(sym).to_string();
            (
                sym.va,
                name,
                "E".to_string(),
                t.status_ok,
                format!("0x{:X}", sym.size),
                sym.va != 0 && s.current_va == sym.va,
            )
        }
        SidebarTab::Imports => {
            let Some(&imp_ref) = layout.filtered_imports.get(idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let (sym, is_delayed) = match imp_ref {
                ImportRef::Regular(i) => (analysis.image.imports.get(i), false),
                ImportRef::Delayed(i) => (analysis.image.delayed_imports.get(i), true),
            };
            let Some(sym) = sym else {
                return div().h(px(22.0)).into_any_element();
            };
            let plt_va = s
                .plt_by_name
                .get(&sym.name)
                .copied()
                .unwrap_or(sym.va);
            let lib = sym
                .library
                .as_deref()
                .unwrap_or("")
                .trim_end_matches(".dll")
                .trim_end_matches(".DLL")
                .trim_end_matches(".so")
                .to_string();
            let (tag, col) = if is_delayed {
                ("D", t.accent_warm)
            } else {
                ("I", t.syn_ctrl)
            };
            (
                plt_va,
                sym.name.clone(),
                tag.to_string(),
                col,
                lib,
                plt_va != 0 && s.current_va == plt_va,
            )
        }
        SidebarTab::Strings => {
            let Some(&s_idx) = s.filtered_string_indices.get(idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let Some(st) = analysis.strings.get(s_idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let preview: String = st
                .value
                .chars()
                .take(64)
                .map(|ch| {
                    if ch == '\n' || ch == '\r' || ch == '\t' {
                        ' '
                    } else {
                        ch
                    }
                })
                .collect();
            (
                st.va,
                format!("\"{preview}\""),
                "S".to_string(),
                t.syn_string,
                format!("{}x", st.xref_count),
                st.va != 0 && s.current_va == st.va,
            )
        }
        SidebarTab::Sections => {
            let Some(&sec_idx) = layout.filtered_sections.get(idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let Some(sec) = analysis.image.sections.get(sec_idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let perms = format!(
                "{}{}{}",
                if sec.readable { 'R' } else { '-' },
                if sec.writable { 'W' } else { '-' },
                if sec.executable { 'X' } else { '-' }
            );
            let ent_col = if sec.entropy > 7.2 {
                t.status_err
            } else if sec.executable {
                t.accent
            } else {
                t.text_secondary
            };
            (
                sec.va,
                sec.name.clone(),
                perms,
                ent_col,
                format!("{:.2}", sec.entropy),
                sec.va != 0
                    && s.current_va >= sec.va
                    && s.current_va < sec.va.saturating_add(sec.size),
            )
        }
        SidebarTab::Names => {
            let Some(ne) = s.filtered_name_entries.get(idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let bc = match ne.tag {
                "USR" => t.accent_warm,
                "EXP" => t.status_ok,
                "PLT" => t.syn_ctrl,
                _ => t.syn_symbol,
            };
            (
                ne.va,
                ne.name.clone(),
                String::new(),
                bc,
                ne.tag.to_string(),
                ne.va != 0 && (s.current_va == ne.va || s.selected_func_va == Some(ne.va)),
            )
        }
        SidebarTab::Types => unreachable!(),
    };

    let bg = if selected {
        c(t.bg_selected)
    } else if idx % 2 == 1 {
        c(t.bg_row_alt)
    } else {
        c(t.bg_panel)
    };
    let entity_click = entity.clone();
    let clickable = va != 0;
    let va_str = if va != 0 {
        theme::format_va(va, false)
    } else {
        "--------".to_string()
    };

    let badge_w = if badge.is_empty() {
        0.0
    } else if badge.len() <= 1 {
        15.0 + 5.0
    } else {
        28.0 + 5.0
    };
    let name_px = (layout.panel_width - layout.va_col_w - badge_w - layout.right_col_w - 30.0)
        .max(24.0);
    let name_max_chars = ((name_px / 6.0).floor() as usize).max(4);

    let primary_display = if s.sidebar_tab == SidebarTab::Strings && primary.chars().count() > name_max_chars {
        let inner = primary.trim_matches('"');
        let inner_cap = name_max_chars.saturating_sub(2).max(2);
        format!("\"{}\"", theme::truncate_ellipsis(inner, inner_cap))
    } else {
        theme::truncate_ellipsis(&primary, name_max_chars)
    };
    let right_display = theme::truncate_ellipsis(&sub_right, right_max_chars);

    div()
        .id(("sb-row", idx))
        .h(px(22.0))
        .w_full()
        .px(px(6.0))
        .flex()
        .items_center()
        .gap(px(5.0))
        .bg(bg)
        .border_l_2()
        .border_color(if selected {
            c(t.accent)
        } else {
            ca(t.border, 0)
        })
        .overflow_hidden()
        .when(clickable, |d| {
            d.cursor_pointer()
                .hover(|st| st.bg(c(t.bg_hover)))
                .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
                    entity_click.update(cx, |this, cx| {
                        this.jump_to_va(va, true, cx);
                    });
                })
        })
        // Fixed-width unified VA column
        .child(
            div()
                .w(px(layout.va_col_w))
                .flex_shrink_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .text_color(if clickable {
                    c(t.syn_address)
                } else {
                    c(t.text_muted)
                })
                .child(va_str),
        )
        // Optional crisp 1-char / perms indicator
        .when(!badge.is_empty(), |d| {
            let bw = if badge.len() <= 1 { 15.0 } else { 28.0 };
            d.child(
                div()
                    .w(px(bw))
                    .flex_shrink_0()
                    .text_center()
                    .rounded(px(theme::RADIUS_BADGE))
                    .bg(ca(badge_col, 0x22))
                    .font_family(theme::FONT_MONO)
                    .text_size(px(8.5))
                    .text_color(c(badge_col))
                    .child(badge),
            )
        })
        // Name column: explicit char-budget ellipsis avoids GPUI mid-glyph slicing
        .child(
            div()
                .flex_1()
                .min_w_0()
                .pr(px(4.0))
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .text_color(if selected {
                    c(t.text_primary)
                } else {
                    c(t.text_secondary)
                })
                .child(primary_display),
        )
        // Fixed-width right-aligned metadata column
        .child(
            div()
                .w(px(layout.right_col_w))
                .flex_shrink_0()
                .text_right()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(if s.sidebar_tab == SidebarTab::Names {
                    c(badge_col)
                } else {
                    c(t.text_muted)
                })
                .child(right_display),
        )
        .into_any_element()
}

fn format_compact_size(sz: u64) -> String {
    if sz >= 1024 * 1024 {
        format!("{:.1}M", sz as f64 / (1024.0 * 1024.0))
    } else if sz >= 10_000 {
        format!("{:.1}K", sz as f64 / 1024.0)
    } else {
        format!("{sz}B")
    }
}
