use std::ops::Range;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled, Window, div, px,
    uniform_list,
};

use crate::ui::state::{SidebarTab, SortField, WorkspaceState};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_sidebar(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let state = &ws.state;
    let tab = state.sidebar_tab;
    let (fn_cnt, exp_cnt, imp_cnt, str_cnt, sec_cnt) = if let Some(a) = &state.analysis {
        (
            state.filtered_func_indices.len(),
            state.filtered_export_indices.len(),
            state.filtered_import_indices.len(),
            state.filtered_string_indices.len(),
            a.image.sections.len(),
        )
    } else {
        (0, 0, 0, 0, 0)
    };

    let item_count = match tab {
        SidebarTab::Functions => fn_cnt,
        SidebarTab::Exports => exp_cnt,
        SidebarTab::Imports => imp_cnt,
        SidebarTab::Strings => str_cnt,
        SidebarTab::Sections => sec_cnt,
    };

    let tab_counts = [fn_cnt, exp_cnt, imp_cnt, str_cnt, sec_cnt];

    let compact = window.viewport_size().width < px(1240.0);
    div()
        .w(px(if compact { 224.0 } else { 276.0 }))
        .flex_shrink_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(theme::BG_PANEL))
        .border_r_1()
        .border_color(c(theme::BORDER))
        // Tab bar
        .child(
            div()
                .flex()
                .items_center()
                .h(px(30.0))
                .px(px(2.0))
                .bg(c(theme::BG_SURFACE))
                .border_b_1()
                .border_color(c(theme::BORDER))
                .children(SidebarTab::ALL.iter().enumerate().map(|(i, &t)| {
                    let active = t == tab;
                    let cnt = format_compact_count(tab_counts[i]);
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
                        .gap(px(3.0))
                        .cursor_pointer()
                        .border_b_2()
                        .border_color(if active {
                            c(theme::ACCENT)
                        } else {
                            ca(theme::BORDER, 0)
                        })
                        .text_size(px(10.5))
                        .text_color(if active {
                            c(theme::TEXT_PRIMARY)
                        } else {
                            c(theme::TEXT_SECONDARY)
                        })
                        .hover(|s| s.bg(c(theme::BG_HOVER)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                this.state.sidebar_tab = t;
                                cx.notify();
                            }),
                        )
                        .child(t.label())
                        .children((!compact).then(|| {
                            div()
                                .text_size(px(9.5))
                                .font_family(theme::FONT_MONO)
                                .text_color(c(theme::TEXT_MUTED))
                                .child(cnt)
                        }))
                })),
        )
        // Filter + Sort bar
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .p(px(6.0))
                .border_b_1()
                .border_color(c(theme::BORDER))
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
                        .text_size(px(10.0))
                        .text_color(c(theme::TEXT_MUTED))
                        .child("SORT")
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .children(
                                    [SortField::Va, SortField::Name, SortField::Size, SortField::Xrefs]
                                        .into_iter()
                                        .enumerate()
                                        .map(|(i, sf)| {
                                            let active = ws.state.sort_field == sf;
                                            let arrow = if active {
                                                if ws.state.sort_asc { " ^" } else { " v" }
                                            } else {
                                                ""
                                            };
                                            div()
                                                .id(("sb-sort", i))
                                                .px(px(5.0))
                                                .py(px(1.0))
                                                .rounded(px(2.0))
                                                .cursor_pointer()
                                                .bg(if active {
                                                    c(theme::ACCENT_DIM)
                                                } else {
                                                    c(theme::BG_SURFACE)
                                                })
                                                .text_color(if active {
                                                    c(theme::ACCENT)
                                                } else {
                                                    c(theme::TEXT_SECONDARY)
                                                })
                                                .hover(|s| s.bg(c(theme::BG_HOVER)))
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
        // Virtualized list
        .child(if item_count == 0 {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(12.0))
                .text_color(c(theme::TEXT_MUTED))
                .child(if ws.state.analysis.is_some() {
                    "No matching items"
                } else {
                    "No binary loaded"
                })
                .into_any_element()
        } else {
            let scroll = ws.state.sidebar_scroll.clone();
            let entity = cx.entity().clone();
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
            .flex_1()
            .w_full()
            .into_any_element()
        })
}

fn render_sidebar_row(
    s: &WorkspaceState,
    idx: usize,
    entity: &gpui::Entity<VoidWorkspace>,
) -> gpui::AnyElement {
    let Some(analysis) = &s.analysis else {
        return div().h(px(24.0)).into_any_element();
    };

    let (va, primary, badge, badge_col, sub_right, selected) = match s.sidebar_tab {
        SidebarTab::Functions => {
            let Some(&f_idx) = s.filtered_func_indices.get(idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let Some(f) = analysis.functions.get(f_idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let name = s.display_func_name(f).to_string();
            let (b, bc) = if f.is_export {
                ("EXP", theme::STATUS_OK)
            } else if f.is_import_stub {
                ("PLT", theme::SYN_CTRL)
            } else {
                ("", theme::TEXT_MUTED)
            };
            let sel = s.selected_func_va == Some(f.va);
            (
                f.va,
                name,
                b.to_string(),
                bc,
                format!("{}B", f.size),
                sel,
            )
        }
        SidebarTab::Exports => {
            let Some(&e_idx) = s.filtered_export_indices.get(idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let Some(sym) = analysis.image.exports.get(e_idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let name = s.display_symbol_name(sym).to_string();
            (
                sym.va,
                name,
                "EXP".to_string(),
                theme::STATUS_OK,
                format!("0x{:x}", sym.size),
                s.current_va == sym.va,
            )
        }
        SidebarTab::Imports => {
            let Some(&i_idx) = s.filtered_import_indices.get(idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let Some(sym) = analysis.image.imports.get(i_idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let plt_va = analysis
                .image
                .plt_stubs
                .iter()
                .find(|p| p.name == sym.name)
                .map(|p| p.stub_va)
                .unwrap_or(sym.va);
            (
                plt_va,
                sym.name.clone(),
                "IMP".to_string(),
                theme::SYN_CTRL,
                sym.library.clone().unwrap_or_default(),
                plt_va != 0 && s.current_va == plt_va,
            )
        }
        SidebarTab::Strings => {
            let Some(&s_idx) = s.filtered_string_indices.get(idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let Some(st) = analysis.strings.get(s_idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let preview: String = st
                .value
                .chars()
                .take(28)
                .map(|ch| if ch == '\n' || ch == '\r' || ch == '\t' { ' ' } else { ch })
                .collect();
            (
                st.va,
                format!("\"{preview}\""),
                st.section.clone(),
                theme::SYN_STRING,
                format!("{}x", st.xref_count),
                s.current_va == st.va,
            )
        }
        SidebarTab::Sections => {
            let Some(sec) = analysis.image.sections.get(idx) else {
                return div().h(px(24.0)).into_any_element();
            };
            let perms = format!(
                "{}{}{}",
                if sec.readable { 'R' } else { '-' },
                if sec.writable { 'W' } else { '-' },
                if sec.executable { 'X' } else { '-' }
            );
            let ent_col = if sec.entropy > 7.2 {
                theme::STATUS_ERR
            } else if sec.executable {
                theme::ACCENT
            } else {
                theme::TEXT_SECONDARY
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
    };

    let bg = if selected {
        c(theme::BG_SELECTED)
    } else if idx % 2 == 1 {
        c(theme::BG_ROW_ALT)
    } else {
        c(theme::BG_PANEL)
    };
    let entity_click = entity.clone();

    div()
        .id(("sb-row", idx))
        .h(px(24.0))
        .w_full()
        .px(px(6.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(4.0))
        .bg(bg)
        .border_l_2()
        .border_color(if selected {
            c(theme::ACCENT)
        } else {
            ca(theme::BORDER, 0)
        })
        .cursor_pointer()
        .hover(|st| st.bg(c(theme::BG_HOVER)))
        .on_mouse_down(MouseButton::Left, move |_ev, _w, cx| {
            if va != 0 {
                entity_click.update(cx, |this, cx| {
                    this.jump_to_va(va, true, cx);
                });
            }
        })
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(5.0))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .text_color(c(theme::SYN_ADDRESS))
                        .child(format!("{va:08x}")),
                )
                .when(!badge.is_empty(), |d| {
                    d.child(
                        div()
                            .px(px(3.0))
                            .rounded(px(2.0))
                            .bg(ca(badge_col, 0x26))
                            .font_family(theme::FONT_MONO)
                            .text_size(px(9.0))
                            .text_color(c(badge_col))
                            .child(badge),
                    )
                })
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .overflow_x_hidden()
                        .whitespace_nowrap()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(if selected {
                            c(theme::TEXT_PRIMARY)
                        } else {
                            c(theme::TEXT_SECONDARY)
                        })
                        .child(primary),
                ),
        )
        .child(
            div()
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .text_color(c(theme::TEXT_MUTED))
                .child(sub_right),
        )
        .into_any_element()
}

trait DivWhen: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
}
impl DivWhen for gpui::Div {}

fn format_compact_count(n: usize) -> String {
    if n >= 10_000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1000.0)
    } else {
        n.to_string()
    }
}
