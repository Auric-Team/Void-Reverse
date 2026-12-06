use gpui::{
    Bounds, Context, InteractiveElement, IntoElement, MouseButton, ParentElement, PathBuilder,
    Styled, canvas, div, fill, point, px, size,
};

use crate::ui::state::NavBandKind;
use crate::ui::theme::{self, c};
use crate::ui::workspace::VoidWorkspace;

pub const NAV_BAND_HEIGHT: f32 = 16.0;

/// IDA Pro-style interactive full-image Binary Navigation Band.
///
/// Renders color-coded segments spanning `[nav_band_min_va .. nav_band_max_va]`
/// (regular functions, exported functions, PLT/import thunks, strings, data, unexplored)
/// with a crisp gold cursor needle and click-to-jump navigation.
pub fn render_nav_band(
    ws: &VoidWorkspace,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let buckets = ws.state.nav_band_buckets.clone();
    let min_va = ws.state.nav_band_min_va;
    let max_va = ws.state.nav_band_max_va;
    let cur_va = ws.state.current_va;
    let has_data = !buckets.is_empty() && max_va > min_va;
    let hover_info = ws.state.nav_band_hover.clone();
    let entity = cx.entity().clone();

    div()
        .id("void-nav-band")
        .h(px(NAV_BAND_HEIGHT))
        .w_full()
        .flex_shrink_0()
        .bg(c(t.bg_base))
        .border_b_1()
        .border_color(c(t.border))
        .flex()
        .items_center()
        // Subtle compact legend on left
        .child(
            div()
                .flex_shrink_0()
                .h_full()
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_r_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.0))
                .text_color(c(t.text_muted))
                .child(legend_dot(t.nav_func, "FN"))
                .child(legend_dot(t.nav_export, "EXP"))
                .child(legend_dot(t.nav_thunk, "PLT"))
                .child(legend_dot(t.nav_string, "STR"))
                .child(legend_dot(t.nav_data, "DAT")),
        )
        // Interactive address band canvas
        .child(
            div()
                .id("void-nav-band-track")
                .relative()
                .flex_1()
                .min_w_0()
                .h_full()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, {
                    let e = entity.clone();
                    move |ev, window, cx| {
                        if !has_data {
                            return;
                        }
                        // Compute proportional VA using viewport width minus legend/readout widths
                        let vw: f32 = window.viewport_size().width.into();
                        let track_left = 178.0_f32;
                        let track_right = (vw - 140.0).max(track_left + 40.0);
                        let click_x: f32 = ev.position.x.into();
                        let frac = ((click_x - track_left) / (track_right - track_left))
                            .clamp(0.0, 1.0) as f64;
                        let target_va = min_va + ((max_va - min_va) as f64 * frac) as u64;
                        e.update(cx, |this, cx| {
                            // Snap to nearest function if inside or very close
                            let snap = this
                                .state
                                .analysis
                                .as_ref()
                                .and_then(|a| a.function_at(target_va).map(|f| f.va))
                                .unwrap_or(target_va);
                            this.jump_to_va(snap, true, cx);
                        });
                    }
                })
                .child(
                    canvas(
                        |_bounds, _window, _cx| (),
                        move |bounds, _state, window, _cx| {
                            let bx: f32 = bounds.origin.x.into();
                            let by: f32 = bounds.origin.y.into();
                            let bw: f32 = bounds.size.width.into();
                            let bh: f32 = bounds.size.height.into();

                            if !has_data || bw <= 2.0 {
                                window.paint_quad(fill(
                                    Bounds::new(point(px(bx), px(by)), size(px(bw), px(bh))),
                                    c(t.nav_unexplored),
                                ));
                                return;
                            }

                            let n = buckets.len() as f32;
                            let step = bw / n;
                            for (i, b) in buckets.iter().enumerate() {
                                let col = match b.kind {
                                    NavBandKind::RegularFunc => t.nav_func,
                                    NavBandKind::ExportFunc => t.nav_export,
                                    NavBandKind::Thunk => t.nav_thunk,
                                    NavBandKind::String => t.nav_string,
                                    NavBandKind::Data => t.nav_data,
                                    NavBandKind::Unexplored => t.nav_unexplored,
                                };
                                let x0 = bx + (i as f32 * step);
                                let w = (step + 0.6).max(1.0);
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(px(x0), px(by + 2.0)),
                                        size(px(w), px((bh - 4.0).max(2.0))),
                                    ),
                                    c(col),
                                ));
                            }

                            // Current VA needle
                            if cur_va >= min_va && cur_va <= max_va {
                                let frac = (cur_va - min_va) as f64 / (max_va - min_va).max(1) as f64;
                                let cx_pos = bx + (bw as f64 * frac) as f32;
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(px(cx_pos - 1.0), px(by)),
                                        size(px(2.0), px(bh)),
                                    ),
                                    c(t.nav_cursor),
                                ));
                                // Top marker triangle
                                let mut tri = PathBuilder::fill();
                                tri.move_to(point(px(cx_pos - 3.5), px(by)));
                                tri.line_to(point(px(cx_pos + 3.5), px(by)));
                                tri.line_to(point(px(cx_pos), px(by + 4.5)));
                                tri.close();
                                if let Ok(path) = tri.build() {
                                    window.paint_path(path, c(t.nav_cursor));
                                }
                            }
                        },
                    )
                    .size_full(),
                ),
        )
        // Right VA range / cursor readout
        .child(
            div()
                .flex_shrink_0()
                .w(px(140.0))
                .h_full()
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_l_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .justify_end()
                .font_family(theme::FONT_MONO)
                .text_size(px(9.5))
                .text_color(c(t.text_muted))
                .whitespace_nowrap()
                .overflow_hidden()
                .child(if let Some((hva, sec)) = hover_info {
                    format!("0x{hva:X} {sec}")
                } else if has_data {
                    format!("{min_va:06X}..{max_va:06X}")
                } else {
                    "NO IMAGE".to_string()
                }),
        )
}

fn legend_dot(col: u32, label: &'static str) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex()
        .items_center()
        .gap(px(3.0))
        .child(div().w(px(5.0)).h(px(5.0)).bg(c(col)))
        .child(div().text_color(c(t.text_muted)).child(label))
}
