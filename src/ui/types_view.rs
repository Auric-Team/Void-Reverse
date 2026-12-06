use std::cell::{Cell, RefCell};
use std::ops::Range;
use std::sync::Arc;

use gpui::prelude::*;
use gpui::{
    AnyElement, ClipboardItem, Context, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, MouseMoveEvent, ParentElement, StatefulInteractiveElement, Styled,
    UniformListScrollHandle, Window, div, px, uniform_list,
};

use crate::ui::state::{ActiveModal, LocalTypeDef, SidebarTab};
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types_db::TypeKind;

const DEFAULT_LIST_W: f32 = 204.0;
const MIN_LIST_W: f32 = 168.0;
const MAX_LIST_W: f32 = 420.0;
const PRIMARY_CTA_BLUE: u32 = 0x3A76F0;
const PRIMARY_CTA_BLUE_HOVER: u32 = 0x4C86F7;

fn estimate_center_width(ws: &VoidWorkspace, window: &Window) -> f32 {
    let vw: f32 = window.viewport_size().width.into();
    let left = if ws.state.show_sidebar {
        ws.state.sidebar_width + 5.0
    } else {
        0.0
    };
    let right = if ws.state.show_inspector {
        ws.state.inspector_width + 5.0
    } else {
        0.0
    };
    (vw - left - right).max(260.0)
}

thread_local! {
    static TYPES_SCROLL: RefCell<UniformListScrollHandle> =
        RefCell::new(UniformListScrollHandle::default());
    static LIST_WIDTH: Cell<f32> = const { Cell::new(DEFAULT_LIST_W) };
    static LIST_DRAG: Cell<Option<(f32, f32)>> = const { Cell::new(None) };
    /// Explicit override when user wants the inner type list even while Sidebar `Types` tab is open.
    static FORCE_INNER_LIST: Cell<bool> = const { Cell::new(false) };
}

enum StructLayoutRow {
    Field {
        offset: usize,
        ty: String,
        name: String,
        size: usize,
    },
    Padding {
        offset: usize,
        size: usize,
        is_tail: bool,
    },
}

fn build_struct_rows(ty: &LocalTypeDef) -> Vec<StructLayoutRow> {
    let mut rows = Vec::with_capacity(ty.fields.len() + 4);
    let mut sorted = ty.fields.clone();
    sorted.sort_by_key(|f| f.offset);

    let mut cursor = 0usize;
    for f in sorted {
        if f.offset > cursor {
            rows.push(StructLayoutRow::Padding {
                offset: cursor,
                size: f.offset - cursor,
                is_tail: false,
            });
        }
        let end = f.offset.saturating_add(f.size);
        cursor = cursor.max(end);
        rows.push(StructLayoutRow::Field {
            offset: f.offset,
            ty: f.ty,
            name: f.name,
            size: f.size,
        });
    }
    if ty.size > cursor {
        rows.push(StructLayoutRow::Padding {
            offset: cursor,
            size: ty.size - cursor,
            is_tail: true,
        });
    }
    rows
}

/// Local Types / Struct, Union, Enum & Typedef Manager (`ViewMode::Types`).
pub fn render_types_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let total_count = ws.state.local_types.len();
    let raw_query = ws.state.types_filter.value.trim().to_string();
    let q = raw_query.to_ascii_lowercase();
    let is_filtered = !q.is_empty();

    let filtered: Vec<usize> = ws
        .state
        .local_types
        .iter()
        .enumerate()
        .filter(|(_, ty)| {
            !is_filtered
                || ty.name.to_ascii_lowercase().contains(&q)
                || ty.kind.to_ascii_lowercase().contains(&q)
                || ty
                    .fields
                    .iter()
                    .any(|f| {
                        f.name.to_ascii_lowercase().contains(&q)
                            || f.ty.to_ascii_lowercase().contains(&q)
                    })
        })
        .map(|(i, _)| i)
        .collect();
    let shown_count = filtered.len();

    // Avoid showing a stale hidden type that doesn't match the active filter
    let active_sel: Option<usize> = if filtered.is_empty() {
        None
    } else if filtered.contains(&ws.state.selected_type_index) {
        Some(ws.state.selected_type_index)
    } else {
        Some(filtered[0])
    };
    let selected_ty = active_sel.and_then(|i| ws.state.local_types.get(i).cloned());

    // Suppress duplicate side-by-side struct list when Sidebar already displays `Types`
    let center_w = estimate_center_width(ws, window);
    let sidebar_shows_types =
        ws.state.show_sidebar && ws.state.sidebar_tab == SidebarTab::Types;
    let force_list = FORCE_INNER_LIST.with(|c| c.get());
    let show_inner_list = !sidebar_shows_types || force_list || is_filtered;
    let max_list_for_pane = (center_w * 0.36).max(MIN_LIST_W).min(MAX_LIST_W);
    let list_w = LIST_WIDTH
        .with(|c| c.get())
        .clamp(MIN_LIST_W, max_list_for_pane);
    let detail_w = if show_inner_list {
        (center_w - list_w - 5.0).max(200.0)
    } else {
        center_w
    };
    let filter_w = if center_w >= 680.0 {
        172.0
    } else if center_w >= 580.0 {
        156.0
    } else {
        118.0
    };
    let dragging_splitter = LIST_DRAG.with(|c| c.get().is_some());

    let db_entry_for_sel = selected_ty
        .as_ref()
        .and_then(|ty| ws.state.annotations.types_db.get(&ty.name).cloned());

    let filtered_arc = Arc::new(filtered);
    let scroll = TYPES_SCROLL.with(|s| s.borrow().clone());
    let entity = cx.entity().clone();

    div()
        .id("types-view-root")
        .flex_1()
        .min_h_0()
        .min_w_0()
        .h_full()
        .w_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        .overflow_hidden()
        .on_mouse_move(cx.listener(move |_this, ev: &MouseMoveEvent, _w, cx| {
            if let Some((orig_x, orig_w)) = LIST_DRAG.with(|c| c.get()) {
                if ev.pressed_button != Some(MouseButton::Left) {
                    LIST_DRAG.with(|c| c.set(None));
                    cx.notify();
                    return;
                }
                let nx: f32 = ev.position.x.into();
                LIST_WIDTH.with(|c| {
                    c.set((orig_w + (nx - orig_x)).clamp(MIN_LIST_W, max_list_for_pane))
                });
                cx.notify();
            }
        }))
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(|_this, _ev, _w, cx| {
                if LIST_DRAG.with(|c| c.take().is_some()) {
                    cx.notify();
                }
            }),
        )
        .on_mouse_up_out(
            MouseButton::Left,
            cx.listener(|_this, _ev, _w, cx| {
                if LIST_DRAG.with(|c| c.take().is_some()) {
                    cx.notify();
                }
            }),
        )
        // Standard 26px Header strip
        .child(
            div()
                .h(px(26.0))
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
                                .flex_shrink_0()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .child("Local Types"),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(if is_filtered && shown_count == 0 {
                                    c(t.status_warn)
                                } else {
                                    c(t.text_muted)
                                })
                                .child(if is_filtered {
                                    format!("{shown_count}/{total_count} defs")
                                } else {
                                    format!("{total_count} defs")
                                }),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(
                            div()
                                .w(px(filter_w))
                                .child(ws.state.types_filter.render(
                                    "types-filter-input",
                                    window,
                                    cx,
                                    |this, win, cx| {
                                        this.state.types_filter.focus.focus(win);
                                        cx.notify();
                                    },
                                )),
                        )
                        .when(sidebar_shows_types, |d| {
                            d.child(types_ghost_btn(
                                t,
                                "types-toggle-list",
                                "List",
                                show_inner_list,
                                cx.listener(|_this, _ev, _w, cx| {
                                    FORCE_INNER_LIST.with(|c| c.set(!c.get()));
                                    cx.notify();
                                }),
                            ))
                        })
                        .child(types_ghost_btn(
                            t,
                            "types-import-h",
                            "Import .h",
                            false,
                            cx.listener(|this, _ev, _w, cx| {
                                let picked = rfd::FileDialog::new()
                                    .set_title("Import C Header (.h / .hpp)")
                                    .add_filter("C Headers", &["h", "hpp", "hh", "inc"])
                                    .add_filter("All Files", &["*"])
                                    .pick_file();
                                let Some(path) = picked else {
                                    return;
                                };
                                match std::fs::read_to_string(&path) {
                                    Ok(src) => {
                                        match this
                                            .state
                                            .annotations
                                            .types_db
                                            .parse_and_add_c_decl(&src)
                                        {
                                            Ok(added) if !added.is_empty() => {
                                                let first_name = added[0].clone();
                                                this.state.sync_local_types_from_db();
                                                if let Some(pos) = this
                                                    .state
                                                    .local_types
                                                    .iter()
                                                    .position(|t| t.name == first_name)
                                                {
                                                    this.state.selected_type_index = pos;
                                                }
                                                this.state.dirty_project = true;
                                                this.state.decompile_cache.clear();
                                                if let Some(fva) = this.state.selected_func_va {
                                                    this.refresh_active_decompile(fva);
                                                }
                                                let fname = path
                                                    .file_name()
                                                    .and_then(|n| n.to_str())
                                                    .unwrap_or("header");
                                                this.set_status(
                                                    format!(
                                                        "Imported {} type(s) from {fname}",
                                                        added.len()
                                                    ),
                                                    false,
                                                    cx,
                                                );
                                            }
                                            Ok(_) => {
                                                this.set_status(
                                                    "No struct/union/enum declarations found in header",
                                                    true,
                                                    cx,
                                                );
                                            }
                                            Err(err) => {
                                                this.set_status(
                                                    format!("Header parse error: {err}"),
                                                    true,
                                                    cx,
                                                );
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        this.set_status(
                                            format!("Failed to read header: {err}"),
                                            true,
                                            cx,
                                        );
                                    }
                                }
                            }),
                        ))
                        .child(types_ghost_btn(
                            t,
                            "types-export-h",
                            "Export .h",
                            false,
                            cx.listener(|this, _ev, _w, cx| {
                                this.export_header_h_dialog(cx);
                            }),
                        ))
                        .child(
                            div()
                                .id("types-add-btn")
                                .flex_shrink_0()
                                .h(px(20.0))
                                .px(px(8.0))
                                .rounded(px(4.0))
                                .bg(c(PRIMARY_CTA_BLUE))
                                .flex()
                                .items_center()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.0))
                                .text_color(c(0xFFFFFF))
                                .whitespace_nowrap()
                                .cursor_pointer()
                                .hover(|s| s.bg(c(PRIMARY_CTA_BLUE_HOVER)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, win, cx| {
                                        this.open_modal(ActiveModal::AddStruct, win, cx);
                                    }),
                                )
                                .child("+ Define Type"),
                        ),
                ),
        )
        // Body: Resizable virtualized type list (hidden when Sidebar already shows Types) | Detail pane
        .child(
            div()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .w_full()
                .flex()
                .overflow_hidden()
                .when(show_inner_list, |d| {
                    let list_body: AnyElement = if shown_count == 0 {
                        div()
                            .flex_1()
                            .w_full()
                            .p(px(16.0))
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(11.0))
                                    .text_color(c(t.text_muted))
                                    .child(if is_filtered {
                                        format!("No types match \"{raw_query}\"")
                                    } else {
                                        "No local types defined".to_string()
                                    }),
                            )
                            .when(is_filtered, |e| {
                                e.child(types_ghost_btn(
                                    t,
                                    "types-clear-filter-left",
                                    "Clear filter",
                                    true,
                                    cx.listener(|this, _ev, _w, cx| {
                                        this.state.types_filter.set_value(String::new());
                                        cx.notify();
                                    }),
                                ))
                            })
                            .into_any_element()
                    } else {
                        let f_arc = Arc::clone(&filtered_arc);
                        let ent = entity.clone();
                        div()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .overflow_hidden()
                            .child(
                                uniform_list(
                                    "types-virtual-list",
                                    shown_count,
                                    move |range: Range<usize>, _w, cx| {
                                        let ws_ref = ent.read(cx);
                                        let pal = theme::p();
                                        let mut out = Vec::with_capacity(range.len());
                                        for row_i in range {
                                            let Some(&ty_idx) = f_arc.get(row_i) else {
                                                continue;
                                            };
                                            let Some(ty) = ws_ref.state.local_types.get(ty_idx)
                                            else {
                                                continue;
                                            };
                                            let active = active_sel == Some(ty_idx);
                                            let ent_click = ent.clone();
                                            out.push(
                                                div()
                                                    .id(("type-tbl-row", ty_idx))
                                                    .h(px(23.0))
                                                    .w_full()
                                                    .px(px(6.0))
                                                    .bg(if active {
                                                        c(pal.bg_selected)
                                                    } else if row_i % 2 == 1 {
                                                        c(pal.bg_row_alt)
                                                    } else {
                                                        c(pal.bg_panel)
                                                    })
                                                    .border_l_2()
                                                    .border_color(if active {
                                                        c(pal.accent)
                                                    } else {
                                                        ca(pal.border, 0)
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(5.0))
                                                    .font_family(theme::FONT_MONO)
                                                    .text_size(px(10.0))
                                                    .overflow_hidden()
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(c(pal.bg_hover)))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        move |_ev, _w, cx| {
                                                            ent_click.update(cx, |this, cx| {
                                                                this.state.selected_type_index =
                                                                    ty_idx;
                                                                cx.notify();
                                                            });
                                                        },
                                                    )
                                                    .child(
                                                        div()
                                                            .w(px(48.0))
                                                            .flex_shrink_0()
                                                            .overflow_hidden()
                                                            .whitespace_nowrap()
                                                            .text_size(px(9.5))
                                                            .text_color(c(pal.syn_keyword))
                                                            .child(ty.kind.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .overflow_hidden()
                                                            .text_ellipsis()
                                                            .whitespace_nowrap()
                                                            .text_color(c(pal.syn_type))
                                                            .child(ty.name.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .w(px(36.0))
                                                            .flex_shrink_0()
                                                            .text_right()
                                                            .text_size(px(9.5))
                                                            .text_color(c(pal.text_muted))
                                                            .child(format!("0x{:x}", ty.size)),
                                                    )
                                                    .into_any_element(),
                                            );
                                        }
                                        out
                                    },
                                )
                                .track_scroll(scroll)
                                .size_full(),
                            )
                            .into_any_element()
                    };

                    d.child(
                        div()
                            .w(px(list_w))
                            .flex_shrink_0()
                            .h_full()
                            .min_h_0()
                            .bg(c(t.bg_panel))
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(
                                div()
                                    .h(px(22.0))
                                    .flex_shrink_0()
                                    .w_full()
                                    .px(px(6.0))
                                    .bg(c(t.bg_surface))
                                    .border_b_1()
                                    .border_color(c(t.border_subtle))
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(9.0))
                                    .text_color(c(t.text_muted))
                                    .child(div().w(px(48.0)).flex_shrink_0().child("KIND"))
                                    .child(div().flex_1().min_w_0().child("NAME"))
                                    .child(
                                        div()
                                            .w(px(36.0))
                                            .flex_shrink_0()
                                            .text_right()
                                            .child("SIZE"),
                                    ),
                            )
                            .child(list_body),
                    )
                    // 1px hairline inside a 5px drag splitter for smooth left-pane resizing
                    .child(
                        div()
                            .id("types-list-splitter")
                            .w(px(5.0))
                            .h_full()
                            .flex_shrink_0()
                            .flex()
                            .justify_center()
                            .cursor_col_resize()
                            .hover(|s| s.bg(ca(t.accent, 0x22)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |_this, ev: &MouseDownEvent, _w, cx| {
                                    LIST_DRAG.with(|c| c.set(Some((ev.position.x.into(), list_w))));
                                    cx.notify();
                                }),
                            )
                            .child(div().w(px(1.0)).h_full().bg(if dragging_splitter {
                                c(t.accent)
                            } else {
                                c(t.border)
                            })),
                    )
                })
                // Right detail inspector
                .child(if let Some(ty) = selected_ty {
                    render_type_detail_pane(t, ty, db_entry_for_sel, detail_w, cx)
                } else {
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap(px(8.0))
                        .p(px(24.0))
                        .child(
                            div()
                                .font_family(theme::FONT_UI)
                                .text_size(px(12.0))
                                .text_color(c(t.text_muted))
                                .child(if is_filtered {
                                    format!("No types matching \"{raw_query}\"")
                                } else {
                                    "Select a type definition to inspect its layout".to_string()
                                }),
                        )
                        .when(is_filtered, |d| {
                            d.child(types_ghost_btn(
                                t,
                                "types-clear-filter-right",
                                "Clear filter",
                                true,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.state.types_filter.set_value(String::new());
                                    cx.notify();
                                }),
                            ))
                        })
                        .into_any_element()
                }),
        )
}

fn render_type_detail_pane(
    t: &ThemePalette,
    ty: LocalTypeDef,
    db_entry: Option<void_reverse::core::types_db::TypeEntry>,
    detail_w: f32,
    cx: &mut Context<VoidWorkspace>,
) -> AnyElement {
    let c_copy = ty.raw_c.clone();
    let edit_seed = ty.raw_c.clone();
    let del_name = ty.name.clone();
    let is_builtin = ty.builtin;

    let is_packed = matches!(
        db_entry.as_ref().map(|e| &e.kind),
        Some(TypeKind::Struct { packed: true, .. })
    );

    let meta_summary = match ty.kind.as_str() {
        "enum" => {
            let member_cnt = match db_entry.as_ref().map(|e| &e.kind) {
                Some(TypeKind::Enum { members, .. }) => members.len(),
                _ => ty.fields.len(),
            };
            format!(
                "underlying = {} B · {} {}",
                ty.size,
                member_cnt,
                if member_cnt == 1 { "member" } else { "members" }
            )
        }
        "typedef" => format!("sizeof = 0x{:X} ({} B) · align = {}", ty.size, ty.size, ty.align),
        "union" => format!(
            "sizeof = 0x{:X} ({} B) · align = {} · {} {}",
            ty.size,
            ty.size,
            ty.align,
            ty.fields.len(),
            if ty.fields.len() == 1 { "member" } else { "members" }
        ),
        _ => {
            let packed_tag = if is_packed { " · packed" } else { "" };
            format!(
                "sizeof = 0x{:X} ({} B) · align = {} · {} {}{packed_tag}",
                ty.size,
                ty.size,
                ty.align,
                ty.fields.len(),
                if ty.fields.len() == 1 { "field" } else { "fields" }
            )
        }
    };

    let layout_section: AnyElement = match ty.kind.as_str() {
        "enum" => render_enum_table(t, &ty, db_entry.as_ref(), detail_w),
        "typedef" => render_typedef_card(t, &ty, db_entry.as_ref()),
        "union" => render_union_table(t, &ty, detail_w),
        _ => render_struct_table(t, &ty, detail_w),
    };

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
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(12.0))
                // Title + metadata + CRUD actions
                .child(
                    div()
                        .w_full()
                        .pb(px(10.0))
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
                                        .text_size(px(13.0))
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .text_color(c(t.syn_keyword))
                                                .child(ty.kind.clone()),
                                        )
                                        .child(
                                            div()
                                                .min_w_0()
                                                .overflow_hidden()
                                                .text_ellipsis()
                                                .whitespace_nowrap()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(c(t.syn_type))
                                                .child(ty.name.clone()),
                                        )
                                        .when(is_builtin, |d| {
                                            d.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(5.0))
                                                    .py(px(1.0))
                                                    .rounded(px(3.0))
                                                    .bg(c(t.bg_elevated))
                                                    .border_1()
                                                    .border_color(c(t.border_subtle))
                                                    .font_family(theme::FONT_UI)
                                                    .text_size(px(9.0))
                                                    .text_color(c(t.text_muted))
                                                    .child("Built-in"),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(3.0))
                                        .child(types_ghost_btn(
                                            t,
                                            "types-edit-btn",
                                            "Edit",
                                            false,
                                            cx.listener(move |this, _ev, win, cx| {
                                                // Flatten comment header lines and strip newlines to fit single-line modal editor cleanly
                                                let compact = edit_seed
                                                    .lines()
                                                    .map(str::trim)
                                                    .filter(|l| !l.is_empty() && !l.starts_with("/*"))
                                                    .map(|l| {
                                                        l.split("//").next().unwrap_or(l).trim()
                                                    })
                                                    .collect::<Vec<_>>()
                                                    .join(" ");
                                                this.open_modal(ActiveModal::AddStruct, win, cx);
                                                this.state.modal_input.set_value(compact);
                                                cx.notify();
                                            }),
                                        ))
                                        .child(types_ghost_btn(
                                            t,
                                            "types-copy-c",
                                            "Copy C",
                                            false,
                                            cx.listener(move |this, _ev, _w, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    c_copy.clone(),
                                                ));
                                                this.set_status(
                                                    "Copied C definition",
                                                    false,
                                                    cx,
                                                );
                                            }),
                                        ))
                                        .when(!is_builtin, |d| {
                                            d.child(
                                                div()
                                                    .id("types-delete-btn")
                                                    .h(px(20.0))
                                                    .px(px(7.0))
                                                    .rounded(px(4.0))
                                                    .flex()
                                                    .items_center()
                                                    .font_family(theme::FONT_UI)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_size(px(10.0))
                                                    .text_color(c(t.status_err))
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(ca(t.status_err, 0x22)))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(move |this, _ev, _w, cx| {
                                                            let removed = this
                                                                .state
                                                                .annotations
                                                                .types_db
                                                                .remove(&del_name);
                                                            if removed {
                                                                this.state.sync_local_types_from_db();
                                                                let max_i = this
                                                                    .state
                                                                    .local_types
                                                                    .len()
                                                                    .saturating_sub(1);
                                                                this.state.selected_type_index =
                                                                    this.state
                                                                        .selected_type_index
                                                                        .min(max_i);
                                                                this.state.dirty_project = true;
                                                                this.state.decompile_cache.clear();
                                                                if let Some(fva) =
                                                                    this.state.selected_func_va
                                                                {
                                                                    this.refresh_active_decompile(
                                                                        fva,
                                                                    );
                                                                }
                                                                this.set_status(
                                                                    format!(
                                                                        "Removed type {del_name}"
                                                                    ),
                                                                    false,
                                                                    cx,
                                                                );
                                                            } else {
                                                                this.set_status(
                                                                    format!(
                                                                        "Type {del_name} not found in TypeDb"
                                                                    ),
                                                                    true,
                                                                    cx,
                                                                );
                                                            }
                                                        }),
                                                    )
                                                    .child("Delete"),
                                            )
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(meta_summary),
                        ),
                )
                // Kind-aware layout table / card
                .child(layout_section)
                // Syntax-highlighted C declaration preview with horizontal scroll
                .child(
                    div()
                        .w_full()
                        .bg(c(t.bg_panel))
                        .border_1()
                        .border_color(c(t.border))
                        .rounded(px(4.0))
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .h(px(22.0))
                                .px(px(10.0))
                                .bg(c(t.bg_surface))
                                .border_b_1()
                                .border_color(c(t.border_subtle))
                                .flex()
                                .items_center()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::MEDIUM)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child("C Declaration"),
                        )
                        .child(
                            div()
                                .id("types-c-hscroll")
                                .w_full()
                                .overflow_x_scroll()
                                .p(px(10.0))
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(10.5))
                                        .children(ty.raw_c.lines().map(|line| {
                                            let compact =
                                                if let Some(rest) = line.strip_prefix("    ") {
                                                    format!("  {rest}")
                                                } else {
                                                    line.to_string()
                                                };
                                            render_colored_c_line(t, &compact)
                                        })),
                                ),
                        ),
                ),
        )
        .into_any_element()
}

fn struct_type_col_width(detail_w: f32) -> f32 {
    if detail_w >= 500.0 {
        140.0
    } else if detail_w >= 370.0 {
        102.0
    } else {
        82.0
    }
}

fn render_struct_table(t: &ThemePalette, ty: &LocalTypeDef, detail_w: f32) -> AnyElement {
    let rows = build_struct_rows(ty);
    let type_w = struct_type_col_width(detail_w);
    div()
        .w_full()
        .min_w_0()
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(4.0))
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(
            div()
                .h(px(22.0))
                .w_full()
                .min_w_0()
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.0))
                .text_color(c(t.text_muted))
                .overflow_hidden()
                .child(div().w(px(54.0)).flex_shrink_0().child("OFFSET"))
                .child(div().w(px(type_w)).flex_shrink_0().child("TYPE"))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(72.0))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child("FIELD"),
                )
                .child(div().w(px(40.0)).flex_shrink_0().text_right().child("SIZE")),
        )
        .children(if rows.is_empty() {
            vec![
                div()
                    .h(px(28.0))
                    .px(px(8.0))
                    .flex()
                    .items_center()
                    .font_family(theme::FONT_UI)
                    .text_size(px(10.5))
                    .text_color(c(t.text_muted))
                    .child("Empty struct (no fields)")
                    .into_any_element(),
            ]
        } else {
            rows.into_iter()
                .enumerate()
                .map(|(ri, row)| match row {
                    StructLayoutRow::Field {
                        offset,
                        ty: fty,
                        name,
                        size,
                    } => div()
                        .h(px(22.0))
                        .w_full()
                        .min_w_0()
                        .px(px(8.0))
                        .bg(if ri % 2 == 1 {
                            c(t.bg_row_alt)
                        } else {
                            c(t.bg_panel)
                        })
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .overflow_hidden()
                        .child(
                            div()
                                .w(px(54.0))
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .text_color(c(t.syn_address))
                                .child(format!("+0x{offset:04X}")),
                        )
                        .child(
                            div()
                                .w(px(type_w))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.syn_type))
                                .child(fty),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(72.0))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.text_primary))
                                .child(name),
                        )
                        .child(
                            div()
                                .w(px(40.0))
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .text_right()
                                .text_color(c(t.text_muted))
                                .child(format!("{size} B")),
                        )
                        .into_any_element(),
                    StructLayoutRow::Padding {
                        offset,
                        size,
                        is_tail,
                    } => div()
                        .h(px(20.0))
                        .w_full()
                        .min_w_0()
                        .px(px(8.0))
                        .bg(ca(t.bg_base, 0x99))
                        .border_t_1()
                        .border_b_1()
                        .border_color(ca(t.border_subtle, 0x66))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .overflow_hidden()
                        .child(
                            div()
                                .w(px(54.0))
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .child(format!("+0x{offset:04X}")),
                        )
                        .child(
                            div()
                                .w(px(type_w))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .child(if is_tail { "[tail pad]" } else { "[pad]" }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(72.0))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .child(format!("uint8_t _pad_{offset:x}[{size}]")),
                        )
                        .child(
                            div()
                                .w(px(40.0))
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .text_right()
                                .child(format!("{size} B")),
                        )
                        .into_any_element(),
                })
                .collect()
        })
        .into_any_element()
}

fn render_union_table(t: &ThemePalette, ty: &LocalTypeDef, detail_w: f32) -> AnyElement {
    let type_w = struct_type_col_width(detail_w);
    div()
        .w_full()
        .min_w_0()
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(4.0))
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(
            div()
                .h(px(22.0))
                .w_full()
                .min_w_0()
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.0))
                .text_color(c(t.text_muted))
                .overflow_hidden()
                .child(div().w(px(54.0)).flex_shrink_0().child("OFFSET"))
                .child(div().w(px(type_w)).flex_shrink_0().child("TYPE"))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(72.0))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child("MEMBER"),
                )
                .child(div().w(px(40.0)).flex_shrink_0().text_right().child("SIZE")),
        )
        .children(ty.fields.iter().enumerate().map(|(fi, f)| {
            div()
                .h(px(22.0))
                .w_full()
                .min_w_0()
                .px(px(8.0))
                .bg(if fi % 2 == 1 {
                    c(t.bg_row_alt)
                } else {
                    c(t.bg_panel)
                })
                .flex()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(10.0))
                .overflow_hidden()
                .child(
                    div()
                        .w(px(54.0))
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_color(c(t.syn_address))
                        .child("+0x0000"),
                )
                .child(
                    div()
                        .w(px(type_w))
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
                        .min_w(px(72.0))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_color(c(t.text_primary))
                        .child(f.name.clone()),
                )
                .child(
                    div()
                        .w(px(40.0))
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .text_right()
                        .text_color(c(t.text_muted))
                        .child(format!("{} B", f.size)),
                )
        }))
        .into_any_element()
}

fn render_enum_table(
    t: &ThemePalette,
    ty: &LocalTypeDef,
    db_entry: Option<&void_reverse::core::types_db::TypeEntry>,
    detail_w: f32,
) -> AnyElement {
    let entries: Vec<(String, String, String)> = match db_entry.map(|e| &e.kind) {
        Some(TypeKind::Enum { members, .. }) => members
            .iter()
            .map(|(m, v)| (m.clone(), format!("{v}"), format!("0x{:X}", *v as u64)))
            .collect(),
        _ => ty
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.ty.trim_start_matches("= ").to_string(), String::new()))
            .collect(),
    };
    let (dec_w, hex_w) = if detail_w >= 460.0 {
        (82.0, 90.0)
    } else {
        (64.0, 72.0)
    };

    div()
        .w_full()
        .min_w_0()
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(4.0))
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(
            div()
                .h(px(22.0))
                .w_full()
                .min_w_0()
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.0))
                .text_color(c(t.text_muted))
                .overflow_hidden()
                .child(
                    div()
                        .flex_1()
                        .min_w(px(72.0))
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .child("ENUMERATOR"),
                )
                .child(div().w(px(dec_w)).flex_shrink_0().text_right().child("DEC"))
                .child(div().w(px(hex_w)).flex_shrink_0().text_right().child("HEX")),
        )
        .children(if entries.is_empty() {
            vec![
                div()
                    .h(px(28.0))
                    .px(px(8.0))
                    .flex()
                    .items_center()
                    .font_family(theme::FONT_UI)
                    .text_size(px(10.5))
                    .text_color(c(t.text_muted))
                    .child("Empty enum (no members)")
                    .into_any_element(),
            ]
        } else {
            entries
                .into_iter()
                .enumerate()
                .map(|(ei, (name, dec, hex))| {
                    div()
                        .h(px(22.0))
                        .w_full()
                        .min_w_0()
                        .px(px(8.0))
                        .bg(if ei % 2 == 1 {
                            c(t.bg_row_alt)
                        } else {
                            c(t.bg_panel)
                        })
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .overflow_hidden()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(72.0))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.text_primary))
                                .child(name),
                        )
                        .child(
                            div()
                                .w(px(dec_w))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_right()
                                .text_color(c(t.syn_immediate))
                                .child(dec),
                        )
                        .child(
                            div()
                                .w(px(hex_w))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_right()
                                .text_color(c(t.text_muted))
                                .child(hex),
                        )
                        .into_any_element()
                })
                .collect()
        })
        .into_any_element()
}

fn render_typedef_card(
    t: &ThemePalette,
    ty: &LocalTypeDef,
    db_entry: Option<&void_reverse::core::types_db::TypeEntry>,
) -> AnyElement {
    let target = match db_entry.map(|e| &e.kind) {
        Some(TypeKind::Typedef { target }) => target.clone(),
        _ => ty
            .fields
            .first()
            .map(|f| f.ty.clone())
            .unwrap_or_else(|| ty.raw_c.trim().to_string()),
    };
    div()
        .w_full()
        .px(px(12.0))
        .py(px(10.0))
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(4.0))
        .flex()
        .items_center()
        .gap(px(10.0))
        .font_family(theme::FONT_MONO)
        .text_size(px(11.0))
        .child(
            div()
                .flex_shrink_0()
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(10.0))
                .text_color(c(t.text_muted))
                .child("Alias for"),
        )
        .child(
            div()
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .text_color(c(t.syn_type))
                .child(target),
        )
        .into_any_element()
}

/// Lightweight syntax highlighter for single C type declaration lines.
fn render_colored_c_line(t: &ThemePalette, line: &str) -> gpui::Div {
    let mut row = div().flex().items_center().whitespace_nowrap();
    let trimmed = line.trim_start();
    if trimmed.starts_with("/*") || trimmed.starts_with('*') || trimmed.starts_with("//") {
        return row.child(
            div()
                .text_color(c(t.syn_comment))
                .child(line.to_string()),
        );
    }

    let (code_part, comment_part) = match line.find("//") {
        Some(pos) => (&line[..pos], Some(&line[pos..])),
        None => (line, None),
    };

    let bytes = code_part.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch == ' ' || ch == '\t' {
            let start = i;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            row = row.child(div().child(code_part[start..i].to_string()));
        } else if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
            {
                i += 1;
            }
            let tok = &code_part[start..i];
            let col = if is_c_keyword(tok) {
                t.syn_keyword
            } else if is_c_builtin_type(tok) || tok.ends_with("_t") {
                t.syn_type
            } else {
                t.text_primary
            };
            row = row.child(div().text_color(c(col)).child(tok.to_string()));
        } else if ch.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
            {
                i += 1;
            }
            row = row.child(
                div()
                    .text_color(c(t.syn_immediate))
                    .child(code_part[start..i].to_string()),
            );
        } else if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            if let Some(end_rel) = code_part[i + 2..].find("*/") {
                i += 2 + end_rel + 2;
            } else {
                i = bytes.len();
            }
            row = row.child(
                div()
                    .text_color(c(t.syn_comment))
                    .child(code_part[start..i].to_string()),
            );
        } else {
            let start = i;
            i += 1;
            row = row.child(
                div()
                    .text_color(c(t.syn_punct))
                    .child(code_part[start..i].to_string()),
            );
        }
    }

    if let Some(cmt) = comment_part {
        row = row.child(div().text_color(c(t.syn_comment)).child(cmt.to_string()));
    }
    row
}

fn is_c_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "struct"
            | "union"
            | "enum"
            | "typedef"
            | "const"
            | "volatile"
            | "static"
            | "extern"
            | "signed"
            | "unsigned"
            | "__attribute__"
            | "packed"
            | "__packed"
    )
}

fn is_c_builtin_type(tok: &str) -> bool {
    matches!(
        tok,
        "void"
            | "bool"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "size_t"
            | "ssize_t"
            | "ptrdiff_t"
            | "intptr_t"
            | "uintptr_t"
            | "__int8"
            | "__int16"
            | "__int32"
            | "__int64"
            | "BYTE"
            | "WORD"
            | "DWORD"
            | "QWORD"
            | "ULONG"
            | "LONG"
            | "HANDLE"
            | "PVOID"
            | "LPVOID"
            | "BOOL"
            | "WCHAR"
            | "CHAR"
            | "USHORT"
            | "UCHAR"
            | "ULONGLONG"
            | "LONGLONG"
            | "SIZE_T"
            | "NTSTATUS"
    )
}

fn types_ghost_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(20.0))
        .px(px(7.0))
        .rounded(px(4.0))
        .bg(if active {
            ca(t.accent, 0x26)
        } else {
            ca(t.bg_panel, 0x00)
        })
        .border_1()
        .border_color(if active {
            ca(t.accent, 0x80)
        } else {
            ca(t.border, 0x00)
        })
        .flex()
        .items_center()
        .justify_center()
        .font_family(theme::FONT_UI)
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(10.0))
        .whitespace_nowrap()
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
