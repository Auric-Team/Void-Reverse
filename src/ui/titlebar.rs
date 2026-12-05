use gpui::{
    InteractiveElement, IntoElement, ParentElement, PathBuilder, Styled, Window,
    WindowControlArea, canvas, div, point, prelude::*, px,
};

use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub const TITLEBAR_HEIGHT: f32 = 32.0;
const CONTROL_BTN_WIDTH: f32 = 46.0;
const TITLEBAR_BG: u32 = 0x080A0F;
const CLOSE_HOVER_BG: u32 = 0xC42B1C;

/// Custom obsidian-dark Windows titlebar using GPUI `WindowControlArea` hitboxes.
///
/// IMPORTANT: Must be mounted as a sibling ABOVE any element with `.track_focus(...)`.
/// In gpui 0.2.2 (`elements/div.rs:2035` + `platform/windows/events.rs:976`), an ancestor
/// `.track_focus(...)` calls `window.prevent_default()` on every `MouseDown`, which
/// aborts `handle_nc_mouse_down_msg` before `nc_button_pressed` / `HTCAPTION` drag runs.
/// Likewise, `WindowControlArea::Drag` must live on a sibling of `Min`/`Max`/`Close`
/// because `window.rs:1138` returns the first matching hitbox in forward order.
pub fn render_titlebar(ws: &VoidWorkspace, window: &Window) -> impl IntoElement {
    let is_maximized = window.is_maximized();

    let breadcrumb = if let Some(analysis) = &ws.state.analysis {
        let mut s = format!(
            "{}  [{} \u{00B7} {}]",
            analysis.image.file_name,
            analysis.image.format.display_name(),
            analysis.image.arch.display_name(),
        );
        if let Some(fva) = ws.state.selected_func_va
            && let Some(func) = analysis.function_at(fva)
        {
            let name = ws
                .state
                .annotations
                .renames
                .get(&fva)
                .map(|r| r.as_str())
                .unwrap_or(func.name.as_str());
            s.push_str("  \u{2014}  ");
            s.push_str(name);
        }
        s
    } else {
        "Binary Analysis & Decompiler".to_string()
    };

    div()
        .id("void-titlebar")
        .h(px(TITLEBAR_HEIGHT))
        .w_full()
        .flex_shrink_0()
        .bg(c(TITLEBAR_BG))
        .border_b_1()
        .border_color(c(theme::BORDER_SUBTLE))
        .flex()
        .justify_between()
        // Left + center draggable caption region (sibling of Min/Max/Close controls)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .flex_col()
                // Leave a 4px top resize edge when windowed so WM_NCHITTEST hits HTTOP
                .when(!is_maximized, |d| d.child(div().h(px(4.0)).w_full()))
                .child(
                    div()
                        .id("void-titlebar-drag")
                        .window_control_area(WindowControlArea::Drag)
                        .flex_1()
                        .min_w_0()
                        .w_full()
                        .px(px(12.0))
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .overflow_hidden()
                        .child(
                            div()
                                .w(px(8.0))
                                .h(px(8.0))
                                .flex_shrink_0()
                                .rounded(px(1.5))
                                .border_1()
                                .border_color(c(theme::ACCENT))
                                .bg(ca(theme::ACCENT, 0x2A)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(theme::TEXT_PRIMARY))
                                .whitespace_nowrap()
                                .child("VOID-REVERSE"),
                        )
                        .child(
                            div()
                                .w(px(1.0))
                                .h(px(11.0))
                                .flex_shrink_0()
                                .bg(c(theme::BORDER)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_UI)
                                .text_size(px(11.0))
                                .text_color(c(theme::TEXT_MUTED))
                                .child(breadcrumb),
                        ),
                ),
        )
        // Right Windows 10/11 native-hit-tested caption buttons (no on_mouse_down/on_click!)
        .child(
            div()
                .h_full()
                .flex_shrink_0()
                .flex()
                // Minimize
                .child(
                    div()
                        .id("win-ctrl-min")
                        .window_control_area(WindowControlArea::Min)
                        .w(px(CONTROL_BTN_WIDTH))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(c(theme::BG_HOVER)))
                        .child(
                            div()
                                .w(px(10.0))
                                .h(px(1.0))
                                .bg(c(theme::TEXT_SECONDARY)),
                        ),
                )
                // Maximize / Restore (Windows 11 Snap Layouts supported via HTMAXBUTTON)
                .child(
                    div()
                        .id("win-ctrl-max")
                        .window_control_area(WindowControlArea::Max)
                        .w(px(CONTROL_BTN_WIDTH))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(c(theme::BG_HOVER)))
                        .child(render_max_restore_glyph(is_maximized)),
                )
                // Close
                .child(
                    div()
                        .id("win-ctrl-close")
                        .window_control_area(WindowControlArea::Close)
                        .w(px(CONTROL_BTN_WIDTH))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(|s| s.bg(c(CLOSE_HOVER_BG)))
                        .child(render_close_glyph()),
                ),
        )
}

fn render_max_restore_glyph(is_maximized: bool) -> gpui::AnyElement {
    if is_maximized {
        // Two overlapping crisp 7x7px vector squares
        div()
            .relative()
            .w(px(10.0))
            .h(px(10.0))
            .child(
                div()
                    .absolute()
                    .top(px(0.0))
                    .right(px(0.0))
                    .w(px(8.0))
                    .h(px(8.0))
                    .border_1()
                    .border_color(c(theme::TEXT_SECONDARY)),
            )
            .child(
                div()
                    .absolute()
                    .bottom(px(0.0))
                    .left(px(0.0))
                    .w(px(8.0))
                    .h(px(8.0))
                    .bg(c(TITLEBAR_BG))
                    .border_1()
                    .border_color(c(theme::TEXT_SECONDARY)),
            )
            .into_any_element()
    } else {
        div()
            .w(px(9.0))
            .h(px(9.0))
            .border_1()
            .border_color(c(theme::TEXT_SECONDARY))
            .into_any_element()
    }
}

fn render_close_glyph() -> impl IntoElement {
    canvas(
        |_bounds, _window, _cx| (),
        |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let col = c(theme::TEXT_PRIMARY);

            let mut p1 = PathBuilder::stroke(px(1.2));
            p1.move_to(point(px(x0 + 0.5), px(y0 + 0.5)));
            p1.line_to(point(px(x0 + w - 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p1.build() {
                window.paint_path(path, col);
            }

            let mut p2 = PathBuilder::stroke(px(1.2));
            p2.move_to(point(px(x0 + w - 0.5), px(y0 + 0.5)));
            p2.line_to(point(px(x0 + 0.5), px(y0 + h - 0.5)));
            if let Ok(path) = p2.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(10.0))
    .h(px(10.0))
}
