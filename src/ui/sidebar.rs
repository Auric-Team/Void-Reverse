use std::ops::Range;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled, Window, div,
    prelude::FluentBuilder, px, uniform_list,
};

use crate::ui::state::{SidebarTab, SortField, ViewMode, WorkspaceState};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_sidebar(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let state = &ws.state;
    let tab = state.sidebar_tab;
    let (fn_cnt, exp_cnt, imp_cnt, str_cnt, sec_cnt, ty_cnt, name_cnt) =
        if let Some(a) = &state.analysis {
            (
                state.filtered_func_indices.len(),
                state.filtered_export_indices.len(),
                state.filtered_import_indices.len(),
                state.filtered_string_indices.len(),
                a.image.sections.len(),
                state.local_types.len(),
                state.filtered_name_entries.len(),
            )
        } else {
            (0, 0, 0, 0, 0, state.local_types.len(), 0)
        };

    let (item_count, total_count, tab_noun) = match tab {
        SidebarTab::Functions => (
            fn_cnt,
            state
                .analysis
                .as_ref()
                .map_or(0, |a| a.functions.len()),
            "functions",
        ),
        SidebarTab::Exports => (
            exp_cnt,
            state
                .analysis
                .as_ref()
                .map_or(0, |a| a.image.exports.len()),
            "exports",
        ),
        SidebarTab::Imports => (
            imp_cnt,
            state
                .analysis
                .as_ref()
                .map_or(0, |a| a.image.imports.len()),
            "imports",
        ),
        SidebarTab::Strings => (
            str_cnt,
            state
                .analysis
                .as_ref()
                .map_or(0, |a| a.strings.len()),
            "strings",
        ),
        SidebarTab::Sections => (sec_cnt, sec_cnt, "sections"),
        SidebarTab::Types => (ty_cnt, ty_cnt, "types"),
        SidebarTab::Names => (name_cnt, name_cnt, "names"),
    };

    let count_summary = if item_count == total_count {
        format!("{total_count} {tab_noun}")
    } else {
        format!("{item_count} / {total_count} {tab_noun}")
    };

    let width = state.sidebar_width.clamp(210.0, 520.0);

    div()
        .w(px(width))
        .flex_shrink_0()
        .h_full()
        .min_h_0()
        .flex()
        .flex_col()
        .bg(c(t.bg_panel))
        .overflow_hidden()
        // Tab strip (7 crisp uniform tabs, zero colliding counts)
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
                        .hover(|s| s.bg(c(t.bg_hover)).text_color(c(t.text_primary)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                this.state.sidebar_tab = st;
                                cx.notify();
                            }),
                        )
                        .child(st.label())
                })),
        )
        // Filter + Count + Sort strip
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
                .child(ws.state.sidebar_filter.render(
                    "sidebar-filter-input",
                    window,
                    cx,
                    |this, window, cx| {
                        this.state.sidebar_filter.focus.focus(window);
                        cx.notify();
                    },
                ))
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
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(count_summary),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .gap(px(2.0))
                                .children(
                                    [SortField::Va, SortField::Name, SortField::Size, SortField::Xrefs]
                                        .into_iter()
                                        .enumerate()
                                        .map(|(i, sf)| {
                                            let active = ws.state.sort_field == sf;
                                            let arrow = if active {
                                                if ws.state.sort_asc { "^" } else { "v" }
                                            } else {
                                                ""
                                            };
                                            div()
                                                .id(("sb-sort", i))
                                                .px(px(4.0))
                                                .py(px(1.0))
                                                .rounded(px(2.0))
                                                .cursor_pointer()
                                                .font_family(theme::FONT_MONO)
                                                .text_size(px(9.5))
                                                .bg(if active {
                                                    c(t.accent_dim)
                                                } else {
                                                    c(t.bg_surface)
                                                })
                                                .text_color(if active {
                                                    c(t.accent)
                                                } else {
                                                    c(t.text_muted)
                                                })
                                                .hover(|s| s.bg(c(t.bg_hover)))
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
                                        }),
                                ),
                        ),
                ),
        )
        // Column Header
        .child(render_column_header(tab))
        // Virtualized list
        .child(if item_count == 0 {
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(11.5))
                .text_color(c(t.text_muted))
                .child(if ws.state.analysis.is_some() || tab == SidebarTab::Types {
                    "No matching items"
                } else {
                    "No binary loaded"
                })
                .into_any_element()
        } else {
            let scroll = ws.state.sidebar_scroll.clone();
            let entity = cx.entity().clone();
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
                            rows.push(render_sidebar_row(s, idx, &entity));
                        }
                        rows
                    })
                    .track_scroll(scroll)
                    .size_full(),
                )
                .into_any_element()
        })
}

fn render_column_header(tab: SidebarTab) -> impl IntoElement {
    let t = theme::p();
    let (c1, c2, c3) = match tab {
        SidebarTab::Functions => ("ADDRESS", "NAME", "SIZE"),
        SidebarTab::Exports => ("ADDRESS", "EXPORT", "SIZE"),
        SidebarTab::Imports => ("THUNK", "IMPORT", "LIB"),
        SidebarTab::Strings => ("ADDRESS", "LITERAL", "XREF"),
        SidebarTab::Sections => ("ADDRESS", "SECTION", "ENT"),
        SidebarTab::Types => ("KIND", "TYPE NAME", "SIZE"),
        SidebarTab::Names => ("ADDRESS", "SYMBOL", "TAG"),
    };
    div()
        .h(px(20.0))
        .flex_shrink_0()
        .w_full()
        .px(px(8.0))
        .bg(c(t.bg_surface))
        .border_b_1()
        .border_color(c(t.border_subtle))
        .flex()
        .items_center()
        .gap(px(6.0))
        .font_family(theme::FONT_MONO)
        .text_size(px(9.0))
        .text_color(c(t.text_muted))
        .child(div().w(px(62.0)).flex_shrink_0().child(c1))
        .child(div().flex_1().min_w_0().child(c2))
        .child(div().w(px(50.0)).flex_shrink_0().text_right().child(c3))
}

fn render_sidebar_row(
    s: &WorkspaceState,
    idx: usize,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::AnyElement {
    let t = theme::p();

    // Types tab works even without a binary loaded
    if s.sidebar_tab == SidebarTab::Types {
        let Some(ty) = s.local_types.get(idx) else {
            return div().h(px(22.0)).into_any_element();
        };
        let selected = s.view_mode == ViewMode::Types && s.selected_type_index == idx;
        let bg = if selected {
            c(t.bg_selected)
        } else if idx % 2 == 1 {
            c(t.bg_row_alt)
        } else {
            c(t.bg_panel)
        };
        let e_click = entity.clone();
        return div()
            .id(("sb-type-row", idx))
            .h(px(22.0))
            .w_full()
            .px(px(6.0))
            .flex()
            .items_center()
            .gap(px(6.0))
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
                    this.state.selected_type_index = idx;
                    this.state.view_mode = ViewMode::Types;
                    cx.notify();
                });
            })
            .child(
                div()
                    .w(px(54.0))
                    .flex_shrink_0()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(10.0))
                    .text_color(c(t.syn_keyword))
                    .child(ty.kind.clone()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(11.0))
                    .text_color(c(t.syn_type))
                    .child(ty.name.clone()),
            )
            .child(
                div()
                    .w(px(48.0))
                    .flex_shrink_0()
                    .text_right()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(10.0))
                    .text_color(c(t.text_muted))
                    .child(format!("0x{:x}", ty.size)),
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
                format!("0x{:x}", sym.size),
                s.current_va == sym.va,
            )
        }
        SidebarTab::Imports => {
            let Some(&i_idx) = s.filtered_import_indices.get(idx) else {
                return div().h(px(22.0)).into_any_element();
            };
            let Some(sym) = analysis.image.imports.get(i_idx) else {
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
            (
                plt_va,
                sym.name.clone(),
                "I".to_string(),
                t.syn_ctrl,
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
                .take(48)
                .map(|ch| if ch == '\n' || ch == '\r' || ch == '\t' { ' ' } else { ch })
                .collect();
            (
                st.va,
                format!("\"{preview}\""),
                "S".to_string(),
                t.syn_string,
                format!("{}x", st.xref_count),
                s.current_va == st.va,
            )
        }
        SidebarTab::Sections => {
            let Some(sec) = analysis.image.sections.get(idx) else {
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
                s.current_va >= sec.va && s.current_va < sec.va.saturating_add(sec.size),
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
                s.current_va == ne.va || s.selected_func_va == Some(ne.va),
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
    let va_str = if va > 0xFFFF_FFFF {
        format!("{va:010x}")
    } else {
        format!("{va:08x}")
    };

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
        .cursor_pointer()
        .hover(|st| st.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
            if va != 0 {
                entity_click.update(cx, |this, cx| {
                    this.jump_to_va(va, true, cx);
                });
            }
        })
        // Fixed-width VA column
        .child(
            div()
                .w(px(62.0))
                .flex_shrink_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .text_color(c(t.syn_address))
                .child(va_str),
        )
        // Optional crisp 1-char / perms indicator
        .when(!badge.is_empty(), |d| {
            let bw = if badge.len() <= 1 { 14.0 } else { 28.0 };
            d.child(
                div()
                    .w(px(bw))
                    .flex_shrink_0()
                    .text_center()
                    .rounded(px(1.5))
                    .bg(ca(badge_col, 0x20))
                    .font_family(theme::FONT_MONO)
                    .text_size(px(9.0))
                    .text_color(c(badge_col))
                    .child(badge),
            )
        })
        // Name column: strictly clipped with ellipsis so it NEVER collides into right column
        .child(
            div()
                .flex_1()
                .min_w_0()
                .pr(px(8.0))
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.5))
                .text_color(if selected {
                    c(t.text_primary)
                } else {
                    c(t.text_secondary)
                })
                .child(primary),
        )
        // Fixed-width right-aligned metadata column
        .child(
            div()
                .w(px(50.0))
                .flex_shrink_0()
                .text_right()
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_muted))
                .child(sub_right),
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
