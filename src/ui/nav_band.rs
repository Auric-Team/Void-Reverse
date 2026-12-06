use std::sync::atomic::{AtomicU32, Ordering};

use gpui::{
    Bounds, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, MouseMoveEvent,
    ParentElement, PathBuilder, StatefulInteractiveElement, Styled, canvas, div, fill, point,
    prelude::*, px, size,
};

use crate::ui::state::NavBandKind;
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub const NAV_BAND_HEIGHT: f32 = 18.0;
const READOUT_WIDTH_PX: f32 = 196.0;

// Measured track bounds in window-space logical pixels (updated every canvas paint).
static NAV_TRACK_LEFT_BITS: AtomicU32 = AtomicU32::new(0);
static NAV_TRACK_TOP_BITS: AtomicU32 = AtomicU32::new(0);
static NAV_TRACK_WIDTH_BITS: AtomicU32 = AtomicU32::new(0);
static NAV_TRACK_HEIGHT_BITS: AtomicU32 = AtomicU32::new(0);

#[inline]
fn store_track_bounds(left: f32, top: f32, width: f32, height: f32) {
    NAV_TRACK_LEFT_BITS.store(left.to_bits(), Ordering::Relaxed);
    NAV_TRACK_TOP_BITS.store(top.to_bits(), Ordering::Relaxed);
    NAV_TRACK_WIDTH_BITS.store(width.to_bits(), Ordering::Relaxed);
    NAV_TRACK_HEIGHT_BITS.store(height.to_bits(), Ordering::Relaxed);
}

#[inline]
fn load_track_bounds() -> Option<(f32, f32, f32, f32)> {
    let left = f32::from_bits(NAV_TRACK_LEFT_BITS.load(Ordering::Relaxed));
    let top = f32::from_bits(NAV_TRACK_TOP_BITS.load(Ordering::Relaxed));
    let width = f32::from_bits(NAV_TRACK_WIDTH_BITS.load(Ordering::Relaxed));
    let height = f32::from_bits(NAV_TRACK_HEIGHT_BITS.load(Ordering::Relaxed));
    (width > 2.0
        && height > 2.0
        && left.is_finite()
        && top.is_finite()
        && width.is_finite()
        && height.is_finite())
    .then_some((left, top, width, height))
}

#[inline]
fn x_to_va(x: f32, left: f32, width: f32, min_va: u64, max_va: u64) -> u64 {
    let frac = ((x - left) / width).clamp(0.0, 1.0) as f64;
    let span = max_va.saturating_sub(min_va) as f64;
    min_va.saturating_add((span * frac).round() as u64)
}

/// IDA Pro-style interactive full-image Binary Navigation Band.
///
/// Renders color-coded segments spanning `[nav_band_min_va .. nav_band_max_va]`
/// (regular functions, exported functions, PLT/import thunks, strings, data, unexplored)
/// with a crisp cursor needle, measured click-to-jump navigation, and live hover readout.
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
    let hover_va = hover_info.as_ref().map(|(va, _)| *va);
    let entity = cx.entity().clone();

    let readout_text = if let Some((hva, ref sec)) = hover_info {
        let va_s = theme::format_va(hva, true);
        let combined = if sec.is_empty() {
            va_s
        } else {
            format!("{va_s} {sec}")
        };
        theme::truncate_ellipsis(&combined, 29)
    } else if has_data {
        let range = format!(
            "{}..{}",
            theme::format_va(min_va, false),
            theme::format_va(max_va, false)
        );
        theme::truncate_ellipsis(&range, 29)
    } else {
        "No image".to_string()
    };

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
                .gap(px(7.0))
                .font_family(theme::FONT_UI)
                .font_weight(FontWeight::MEDIUM)
                .text_size(px(9.0))
                .text_color(c(t.text_muted))
                .child(legend_dot(t.nav_func, "FN"))
                .child(legend_dot(t.nav_export, "EXP"))
                .child(legend_dot(t.nav_thunk, "PLT"))
                .child(legend_dot(t.nav_string, "STR"))
                .child(legend_dot(t.nav_data, "DAT")),
        )
        // Interactive address band canvas with real measured bounds
        .child(
            div()
                .id("void-nav-band-track")
                .relative()
                .flex_1()
                .min_w_0()
                .h_full()
                .when(has_data, |d| d.cursor_pointer())
                .on_mouse_down(MouseButton::Left, {
                    let e = entity.clone();
                    move |ev, _window, cx| {
                        if !has_data {
                            return;
                        }
                        let Some((left, _top, width, _height)) = load_track_bounds() else {
                            return;
                        };
                        let click_x: f32 = ev.position.x.into();
                        let target_va = x_to_va(click_x, left, width, min_va, max_va);
                        e.update(cx, |this, cx| {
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
                .on_mouse_move({
                    let e = entity.clone();
                    move |ev: &MouseMoveEvent, _window, cx| {
                        if !has_data {
                            return;
                        }
                        let Some((left, top, width, height)) = load_track_bounds() else {
                            return;
                        };
                        let mx: f32 = ev.position.x.into();
                        let my: f32 = ev.position.y.into();
                        if mx < left || mx > left + width || my < top || my > top + height {
                            e.update(cx, |this, cx| {
                                if this.state.nav_band_hover.take().is_some() {
                                    cx.notify();
                                }
                            });
                            return;
                        }
                        let target_va = x_to_va(mx, left, width, min_va, max_va);
                        e.update(cx, |this, cx| {
                            let sec = this
                                .state
                                .analysis
                                .as_ref()
                                .and_then(|a| a.image.section_at_va(target_va))
                                .map(|s| s.name.clone())
                                .unwrap_or_else(|| "unmapped".to_string());
                            let unchanged = this
                                .state
                                .nav_band_hover
                                .as_ref()
                                .is_some_and(|(old_va, old_sec)| {
                                    *old_va == target_va && *old_sec == sec
                                });
                            if !unchanged {
                                this.state.nav_band_hover = Some((target_va, sec));
                                cx.notify();
                            }
                        });
                    }
                })
                .on_hover({
                    let e = entity.clone();
                    move |hovered, _window, cx| {
                        if !*hovered {
                            e.update(cx, |this, cx| {
                                if this.state.nav_band_hover.take().is_some() {
                                    cx.notify();
                                }
                            });
                        }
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
                            store_track_bounds(bx, by, bw, bh);

                            if !has_data || bw <= 2.0 {
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(px(bx), px(by + 3.0)),
                                        size(px(bw.max(0.0)), px((bh - 6.0).max(2.0))),
                                    ),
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
                                        point(px(x0), px(by + 2.5)),
                                        size(px(w), px((bh - 5.0).max(2.0))),
                                    ),
                                    c(col),
                                ));
                            }

                            let span = max_va.saturating_sub(min_va).max(1) as f64;

                            // Subtle hover indicator hairline
                            if let Some(hva) = hover_va
                                && hva >= min_va
                                && hva <= max_va
                            {
                                let hfrac = (hva - min_va) as f64 / span;
                                let hx = bx + (bw as f64 * hfrac) as f32;
                                window.paint_quad(fill(
                                    Bounds::new(point(px(hx - 0.5), px(by)), size(px(1.0), px(bh))),
                                    ca(t.text_primary, 0xB8),
                                ));
                            }

                            // Current VA needle
                            if cur_va >= min_va && cur_va <= max_va {
                                let frac = (cur_va - min_va) as f64 / span;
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
        // Right VA range / live hover readout
        .child(
            div()
                .flex_shrink_0()
                .w(px(READOUT_WIDTH_PX))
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
                .text_color(if hover_info.is_some() {
                    c(t.text_primary)
                } else {
                    c(t.text_muted)
                })
                .whitespace_nowrap()
                .overflow_hidden()
                .child(readout_text),
        )
}

fn legend_dot(col: u32, label: &'static str) -> impl IntoElement {
    let t = theme::p();
    div()
        .flex()
        .items_center()
        .gap(px(3.0))
        .child(
            div()
                .w(px(5.5))
                .h(px(5.5))
                .rounded(px(1.5))
                .bg(c(col)),
        )
        .child(div().text_color(c(t.text_muted)).child(label))
}
