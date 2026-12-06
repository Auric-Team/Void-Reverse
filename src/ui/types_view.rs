use gpui::{
    ClipboardItem, Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::ui::state::ActiveModal;
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

/// Local Types / Struct & Enum Data Type Manager (`ViewMode::Types`).
pub fn render_types_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let q = ws.state.types_filter.value.trim().to_ascii_lowercase();
    let filtered: Vec<usize> = ws
        .state
        .local_types
        .iter()
        .enumerate()
        .filter(|(_, ty)| {
            q.is_empty()
                || ty.name.to_ascii_lowercase().contains(&q)
                || ty.kind.to_ascii_lowercase().contains(&q)
                || ty
                    .fields
                    .iter()
                    .any(|f| f.name.to_ascii_lowercase().contains(&q))
        })
        .map(|(i, _)| i)
        .collect();

    let sel_idx = ws
        .state
        .selected_type_index
        .min(ws.state.local_types.len().saturating_sub(1));
    let selected_ty = ws.state.local_types.get(sel_idx).cloned();

    div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .h_full()
        .w_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        .overflow_hidden()
        // Compact Header strip (zero clipping even with Sidebar + Inspector docked)
        .child(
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
                .gap(px(8.0))
                .overflow_hidden()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_primary))
                                .child("LOCAL TYPES"),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!("{} defs", ws.state.local_types.len())),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(div().w(px(168.0)).child(ws.state.types_filter.render(
                            "types-filter-input",
                            window,
                            cx,
                            |this, win, cx| {
                                this.state.types_filter.focus.focus(win);
                                cx.notify();
                            },
                        )))
                        .child(
                            div()
                                .id("types-add-btn")
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(2.0))
                                .bg(c(t.accent_dim))
                                .border_1()
                                .border_color(c(t.accent))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.accent))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, win, cx| {
                                        this.open_modal(ActiveModal::AddStruct, win, cx);
                                    }),
                                )
                                .child("+ Define Struct"),
                        ),
                ),
        )
        // Body: Left compact type list (240px) | Right full-width struct inspector
        .child(
            div()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .w_full()
                .flex()
                .overflow_hidden()
                // Left list
                .child(
                    div()
                        .w(px(236.0))
                        .flex_shrink_0()
                        .h_full()
                        .min_h_0()
                        .border_r_1()
                        .border_color(c(t.border))
                        .bg(c(t.bg_panel))
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(
                            div()
                                .h(px(22.0))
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
                                .child(div().w(px(40.0)).flex_shrink_0().child("KIND"))
                                .child(div().flex_1().min_w_0().child("NAME"))
                                .child(div().w(px(40.0)).flex_shrink_0().text_right().child("SIZE")),
                        )
                        .child(
                            div()
                                .id("types-list-scroll")
                                .flex_1()
                                .min_h_0()
                                .w_full()
                                .overflow_y_scroll()
                                .flex()
                                .flex_col()
                                .children(filtered.into_iter().enumerate().map(|(row_i, ty_idx)| {
                                    let ty = &ws.state.local_types[ty_idx];
                                    let active = ty_idx == sel_idx;
                                    div()
                                        .id(("type-tbl-row", ty_idx))
                                        .h(px(23.0))
                                        .w_full()
                                        .px(px(8.0))
                                        .bg(if active {
                                            c(t.bg_selected)
                                        } else if row_i % 2 == 1 {
                                            c(t.bg_row_alt)
                                        } else {
                                            c(t.bg_panel)
                                        })
                                        .border_l_2()
                                        .border_color(if active {
                                            c(t.accent)
                                        } else {
                                            ca(t.border, 0)
                                        })
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .overflow_hidden()
                                        .cursor_pointer()
                                        .hover(|s| s.bg(c(t.bg_hover)))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _ev, _w, cx| {
                                                this.state.selected_type_index = ty_idx;
                                                cx.notify();
                                            }),
                                        )
                                        .child(
                                            div()
                                                .w(px(40.0))
                                                .flex_shrink_0()
                                                .text_size(px(9.5))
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
                                                .text_color(c(t.syn_type))
                                                .child(ty.name.clone()),
                                        )
                                        .child(
                                            div()
                                                .w(px(40.0))
                                                .flex_shrink_0()
                                                .text_right()
                                                .text_size(px(9.5))
                                                .text_color(c(t.text_muted))
                                                .child(format!("0x{:x}", ty.size)),
                                        )
                                })),
                        ),
                )
                // Right struct layout + C definition (explicit full-width constrained layout)
                .child(if let Some(ty) = selected_ty {
                    let c_copy = ty.raw_c.clone();
                    div()
                        .id("types-detail-scroll")
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .min_h_0()
                        .overflow_y_scroll()
                        .p(px(12.0))
                        .child(
                            div()
                                .w_full()
                                .flex()
                                .flex_col()
                                .gap(px(10.0))
                                // Two-line crisp title + metadata + Copy C button
                                .child(
                                    div()
                                        .w_full()
                                        .pb(px(8.0))
                                        .border_b_1()
                                        .border_color(c(t.border))
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .child(
                                            div()
                                                .w_full()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(8.0))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(6.0))
                                                        .font_family(theme::FONT_MONO)
                                                        .text_size(px(12.5))
                                                        .child(
                                                            div()
                                                                .flex_shrink_0()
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
                                                                .text_color(c(t.syn_type))
                                                                .child(ty.name.clone()),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .id("types-copy-c")
                                                        .flex_shrink_0()
                                                        .px(px(8.0))
                                                        .py(px(2.0))
                                                        .rounded(px(2.0))
                                                        .bg(c(t.bg_elevated))
                                                        .border_1()
                                                        .border_color(c(t.border))
                                                        .font_family(theme::FONT_MONO)
                                                        .text_size(px(10.0))
                                                        .text_color(c(t.text_secondary))
                                                        .cursor_pointer()
                                                        .hover(|s| s.bg(c(t.bg_hover)))
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(move |this, _ev, _w, cx| {
                                                                cx.write_to_clipboard(
                                                                    ClipboardItem::new_string(
                                                                        c_copy.clone(),
                                                                    ),
                                                                );
                                                                this.set_status(
                                                                    "Copied C struct definition",
                                                                    false,
                                                                    cx,
                                                                );
                                                            }),
                                                        )
                                                        .child("Copy C"),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .font_family(theme::FONT_MONO)
                                                .text_size(px(10.0))
                                                .text_color(c(t.text_muted))
                                                .child(format!(
                                                    "sizeof = 0x{:X} ({} B) · align = {} · {} fields",
                                                    ty.size,
                                                    ty.size,
                                                    ty.align,
                                                    ty.fields.len()
                                                )),
                                        ),
                                )
                                // Field offset layout table (all 4 columns always visible!)
                                .child(
                                    div()
                                        .w_full()
                                        .bg(c(t.bg_panel))
                                        .border_1()
                                        .border_color(c(t.border))
                                        .rounded(px(2.0))
                                        .flex()
                                        .flex_col()
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .h(px(22.0))
                                                .w_full()
                                                .px(px(8.0))
                                                .bg(c(t.bg_surface))
                                                .border_b_1()
                                                .border_color(c(t.border))
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .font_family(theme::FONT_MONO)
                                                .text_size(px(9.0))
                                                .text_color(c(t.text_muted))
                                                .child(div().w(px(56.0)).flex_shrink_0().child("OFFSET"))
                                                .child(div().w(px(96.0)).flex_shrink_0().child("TYPE"))
                                                .child(div().flex_1().min_w_0().child("FIELD"))
                                                .child(
                                                    div()
                                                        .w(px(42.0))
                                                        .flex_shrink_0()
                                                        .text_right()
                                                        .child("SIZE"),
                                                ),
                                        )
                                        .children(ty.fields.iter().enumerate().map(|(fi, f)| {
                                            div()
                                                .h(px(22.0))
                                                .w_full()
                                                .px(px(8.0))
                                                .bg(if fi % 2 == 1 {
                                                    c(t.bg_row_alt)
                                                } else {
                                                    c(t.bg_panel)
                                                })
                                                .flex()
                                                .items_center()
                                                .gap(px(8.0))
                                                .font_family(theme::FONT_MONO)
                                                .text_size(px(10.5))
                                                .overflow_hidden()
                                                .child(
                                                    div()
                                                        .w(px(56.0))
                                                        .flex_shrink_0()
                                                        .text_color(c(t.syn_address))
                                                        .child(format!("+0x{:04X}", f.offset)),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(96.0))
                                                        .flex_shrink_0()
                                                        .overflow_hidden()
                                                        .text_ellipsis()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.syn_type))
                                                        .child(f.ty.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .overflow_hidden()
                                                        .text_ellipsis()
                                                        .whitespace_nowrap()
                                                        .text_color(c(t.text_primary))
                                                        .child(f.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(42.0))
                                                        .flex_shrink_0()
                                                        .text_right()
                                                        .text_color(c(t.text_muted))
                                                        .child(format!("{}B", f.size)),
                                                )
                                        })),
                                )
                                // Clean C declaration block (compact indentation so comments fit cleanly!)
                                .child(
                                    div()
                                        .w_full()
                                        .p(px(10.0))
                                        .bg(c(t.bg_panel))
                                        .border_1()
                                        .border_color(c(t.border))
                                        .rounded(px(2.0))
                                        .overflow_hidden()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .children(ty.raw_c.lines().map(|line| {
                                            // Normalize 4-space indent to 2-space so full lines fit cleanly
                                            let compact = if let Some(rest) = line.strip_prefix("    ") {
                                                format!("  {rest}")
                                            } else {
                                                line.to_string()
                                            };
                                            div()
                                                .w_full()
                                                .overflow_hidden()
                                                .text_ellipsis()
                                                .whitespace_nowrap()
                                                .text_color(c(t.text_secondary))
                                                .child(compact)
                                        })),
                                ),
                        )
                        .into_any_element()
                } else {
                    div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(11.5))
                        .text_color(c(t.text_muted))
                        .child("Select a type definition to inspect field offsets")
                        .into_any_element()
                }),
        )
}
