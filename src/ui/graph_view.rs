use std::collections::VecDeque;

use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, PathBuilder, Point,
    Styled, Window, canvas, div, point, px,
};
use rustc_hash::{FxHashMap, FxHashSet};

use void_reverse::core::types::{CfgGraph, EdgeKind, InsnKind};
use crate::ui::state::{GraphEdgeLayout, GraphLayout, GraphNodeLayout};
use crate::ui::theme::{self, c};
use crate::ui::workspace::VoidWorkspace;

pub fn compute_graph_layout(cfg: &CfgGraph) -> GraphLayout {
    if cfg.blocks.is_empty() {
        return GraphLayout {
            function_va: cfg.function_va,
            ..Default::default()
        };
    }

    let max_blocks = cfg.blocks.len().min(120);
    let n = max_blocks;
    let mut id_to_idx = FxHashMap::default();
    for (i, b) in cfg.blocks.iter().take(n).enumerate() {
        id_to_idx.insert(b.id, i);
    }

    // BFS layer assignment (DAG-friendly with visited guard)
    let mut layer = vec![0usize; n];
    let mut visited = FxHashSet::default();
    let mut q = VecDeque::new();
    visited.insert(0usize);
    q.push_back(0usize);

    while let Some(u) = q.pop_front() {
        let lu = layer[u];
        for e in &cfg.blocks[u].succs {
            if let Some(&v) = id_to_idx.get(&e.to_block) {
                if !visited.contains(&v) {
                    visited.insert(v);
                    layer[v] = lu + 1;
                    q.push_back(v);
                } else if layer[v] <= lu && v != u && lu < n {
                    // Only push forward if not a back-edge loop
                    if cfg.blocks[v].start_va > cfg.blocks[u].start_va {
                        layer[v] = lu + 1;
                    }
                }
            }
        }
    }

    let max_layer = layer.iter().copied().max().unwrap_or(0);
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); max_layer + 1];
    for (i, &l) in layer.iter().enumerate() {
        layers[l].push(i);
    }

    let mut nodes: Vec<Option<GraphNodeLayout>> = vec![None; n];
    let mut max_layer_width = 0.0f32;

    let mut layer_widths = Vec::with_capacity(layers.len());
    let mut layer_heights = Vec::with_capacity(layers.len());

    for grp in &layers {
        let mut w_sum = 0.0f32;
        let mut h_max = 0.0f32;
        for (k, &idx) in grp.iter().enumerate() {
            let b = &cfg.blocks[idx];
            let shown_insns = b.insns.len().min(28).max(1);
            let bw = 320.0f32;
            let bh = 28.0 + (shown_insns as f32) * 16.0 + 8.0;
            if k > 0 {
                w_sum += 32.0;
            }
            w_sum += bw;
            h_max = h_max.max(bh);
        }
        max_layer_width = max_layer_width.max(w_sum);
        layer_widths.push(w_sum);
        layer_heights.push(h_max);
    }

    let canvas_pad = 40.0f32;
    let total_width = max_layer_width + canvas_pad * 2.0;
    let mut cur_y = canvas_pad;

    for (l_idx, grp) in layers.iter().enumerate() {
        let lw = layer_widths[l_idx];
        let mut cur_x = (total_width - lw) * 0.5;
        for &idx in grp {
            let b = &cfg.blocks[idx];
            let shown_insns = b.insns.len().min(28).max(1);
            let bw = 320.0f32;
            let bh = 28.0 + (shown_insns as f32) * 16.0 + 8.0;
            nodes[idx] = Some(GraphNodeLayout {
                block: b.clone(),
                x: cur_x,
                y: cur_y,
                width: bw,
                height: bh,
            });
            cur_x += bw + 32.0;
        }
        cur_y += layer_heights[l_idx] + 48.0;
    }

    let nodes: Vec<GraphNodeLayout> = nodes.into_iter().flatten().collect();
    let mut edges = Vec::new();
    for (u_idx, node) in nodes.iter().enumerate() {
        for e in &node.block.succs {
            if let Some(&v_idx) = id_to_idx.get(&e.to_block)
                && let Some(target) = nodes.get(v_idx)
            {
                let from_x = match e.kind {
                    EdgeKind::TrueBranch => node.x + node.width * 0.35,
                    EdgeKind::FalseBranch => node.x + node.width * 0.65,
                    _ => node.x + node.width * 0.5,
                };
                let from_y = node.y + node.height;
                let to_x = target.x + target.width * 0.5;
                let to_y = target.y;
                let _ = u_idx;
                edges.push(GraphEdgeLayout {
                    from_x,
                    from_y,
                    to_x,
                    to_y,
                    kind: e.kind,
                });
            }
        }
    }

    GraphLayout {
        function_va: cfg.function_va,
        nodes,
        edges,
        total_width: total_width.max(600.0),
        total_height: (cur_y + canvas_pad).max(400.0),
    }
}

pub fn center_graph_pan_x(gl: &GraphLayout, zoom: f32, viewport_w: f32) -> f32 {
    if let Some(b0) = gl.nodes.first() {
        let b0_center = (b0.x + b0.width * 0.5) * zoom;
        viewport_w * 0.5 - b0_center
    } else {
        (viewport_w - gl.total_width * zoom) * 0.5
    }
}

pub fn render_graph_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let Some(layout) = ws.state.graph_layout.clone() else {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(theme::BG_BASE))
            .text_size(px(12.0))
            .text_color(c(theme::TEXT_MUTED))
            .child("Select a function to inspect its Control Flow Graph")
            .into_any_element();
    };

    let win_w: f32 = window.viewport_size().width.into();
    let compact = win_w < 1240.0;
    let mut used_w = 0.0f32;
    if ws.state.show_sidebar {
        used_w += if compact { 224.0 } else { 276.0 };
    }
    if ws.state.show_inspector {
        used_w += if compact { 216.0 } else { 272.0 };
    }
    let vp_w = (win_w - used_w).max(400.0);

    let zoom = ws.state.graph_zoom;
    let pan_x = ws.state.graph_pan_x;
    let pan_y = ws.state.graph_pan_y;
    let selected_block = ws.state.graph_selected_block;
    let func_name = ws
        .state
        .resolve_name_at_va(layout.function_va)
        .unwrap_or_else(|| format!("sub_{:x}", layout.function_va));

    let edges = layout.edges.clone();

    div()
        .flex_1()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(theme::BG_BASE))
        // Graph toolbar
        .child(
            div()
                .h(px(28.0))
                .px(px(10.0))
                .bg(c(theme::BG_SURFACE))
                .border_b_1()
                .border_color(c(theme::BORDER))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_MUTED))
                                .child("CFG"),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(theme::ACCENT))
                                .child(func_name),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_MUTED))
                                .child(format!(
                                    "{} blocks  {} edges  (drag to pan)",
                                    layout.nodes.len(),
                                    layout.edges.len()
                                )),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(graph_btn(
                            "graph-zoom-out",
                            "-",
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.graph_zoom = (this.state.graph_zoom - 0.15).max(0.35);
                                cx.notify();
                            }),
                        ))
                        .child(
                            div()
                                .px(px(6.0))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(theme::TEXT_SECONDARY))
                                .child(format!("{:.0}%", zoom * 100.0)),
                        )
                        .child(graph_btn(
                            "graph-zoom-in",
                            "+",
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.graph_zoom = (this.state.graph_zoom + 0.15).min(2.0);
                                cx.notify();
                            }),
                        ))
                        .child(graph_btn(
                            "graph-fit",
                            "Fit",
                            cx.listener(move |this, _ev, _w, cx| {
                                if let Some(gl) = &this.state.graph_layout {
                                    let fit = (vp_w / gl.total_width)
                                        .min(620.0 / gl.total_height)
                                        .clamp(0.4, 1.0);
                                    this.state.graph_zoom = fit;
                                    this.state.graph_pan_x = center_graph_pan_x(gl, fit, vp_w);
                                    this.state.graph_pan_y = 20.0;
                                    cx.notify();
                                }
                            }),
                        ))
                        .child(graph_btn(
                            "graph-reset",
                            "100%",
                            cx.listener(move |this, _ev, _w, cx| {
                                if let Some(gl) = &this.state.graph_layout {
                                    this.state.graph_zoom = 1.0;
                                    this.state.graph_pan_x = center_graph_pan_x(gl, 1.0, vp_w);
                                    this.state.graph_pan_y = 20.0;
                                    cx.notify();
                                }
                            }),
                        )),
                ),
        )
        // Interactive graph viewport
        .child(
            div()
                .id("graph-viewport")
                .relative()
                .flex_1()
                .w_full()
                .overflow_hidden()
                .bg(c(theme::BG_BASE))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, ev: &gpui::MouseDownEvent, _w, _cx| {
                        this.state.graph_dragging = true;
                        this.state.graph_drag_last =
                            Some((ev.position.x.into(), ev.position.y.into()));
                    }),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _ev, _w, _cx| {
                        this.state.graph_dragging = false;
                        this.state.graph_drag_last = None;
                    }),
                )
                .on_mouse_move(cx.listener(|this, ev: &gpui::MouseMoveEvent, _w, cx| {
                    if this.state.graph_dragging
                        && let Some((lx, ly)) = this.state.graph_drag_last
                    {
                        let nx: f32 = ev.position.x.into();
                        let ny: f32 = ev.position.y.into();
                        this.state.graph_pan_x += nx - lx;
                        this.state.graph_pan_y += ny - ly;
                        this.state.graph_drag_last = Some((nx, ny));
                        cx.notify();
                    }
                }))
                .on_scroll_wheel(cx.listener(|this, ev: &gpui::ScrollWheelEvent, _w, cx| {
                    let dy = match ev.delta {
                        gpui::ScrollDelta::Lines(p) => p.y,
                        gpui::ScrollDelta::Pixels(p) => f32::from(p.y) / 24.0,
                    };
                    if dy.abs() > f32::EPSILON {
                        let factor = if dy > 0.0 { 1.1 } else { 0.9 };
                        this.state.graph_zoom = (this.state.graph_zoom * factor).clamp(0.3, 2.5);
                        cx.notify();
                    }
                }))
                // Edge canvas layer
                .child(
                    canvas(
                        move |_bounds, _w, _cx| edges,
                        move |bounds, edges, window, _cx| {
                            let ox: f32 = bounds.origin.x.into();
                            let oy: f32 = bounds.origin.y.into();
                            for e in edges {
                                let p1 = point(
                                    px(ox + pan_x + e.from_x * zoom),
                                    px(oy + pan_y + e.from_y * zoom),
                                );
                                let p2 = point(
                                    px(ox + pan_x + e.to_x * zoom),
                                    px(oy + pan_y + e.to_y * zoom),
                                );
                                let col = match e.kind {
                                    EdgeKind::TrueBranch => c(theme::EDGE_TRUE),
                                    EdgeKind::FalseBranch => c(theme::EDGE_FALSE),
                                    EdgeKind::Indirect | EdgeKind::SwitchCase => {
                                        c(theme::EDGE_INDIRECT)
                                    }
                                    EdgeKind::Unconditional | EdgeKind::Fallthrough => {
                                        c(theme::EDGE_UNCOND)
                                    }
                                };

                                let p1y: f32 = p1.y.into();
                                let p2x: f32 = p2.x.into();
                                let p2y: f32 = p2.y.into();
                                let dy = ((p2y - p1y).abs() * 0.45).max(24.0 * zoom);
                                let ctrl1: Point<gpui::Pixels> = point(p1.x, px(p1y + dy));
                                let ctrl2: Point<gpui::Pixels> = point(p2.x, px(p2y - dy));

                                let mut pb = PathBuilder::stroke(px((1.5 * zoom).max(1.0)));
                                pb.move_to(p1);
                                pb.cubic_bezier_to(p2, ctrl1, ctrl2);
                                if let Ok(path) = pb.build() {
                                    window.paint_path(path, col);
                                }

                                // Arrowhead
                                let aw = 5.0 * zoom;
                                let ah = 7.0 * zoom;
                                let mut arrow = PathBuilder::fill();
                                arrow.add_polygon(
                                    &[
                                        p2,
                                        point(px(p2x - aw), px(p2y - ah)),
                                        point(px(p2x + aw), px(p2y - ah)),
                                    ],
                                    true,
                                );
                                if let Ok(ap) = arrow.build() {
                                    window.paint_path(ap, col);
                                }
                            }
                        },
                    )
                    .size_full()
                    .absolute(),
                )
                // Basic block nodes
                .children(layout.nodes.into_iter().map(|node| {
                    let b = node.block;
                    let bid = b.id;
                    let bva = b.start_va;
                    let is_sel = selected_block == Some(bid);
                    let left = pan_x + node.x * zoom;
                    let top = pan_y + node.y * zoom;
                    let w = node.width * zoom;
                    let h = node.height * zoom;
                    let font_sz = (11.0 * zoom).clamp(8.0, 14.0);
                    let hdr_sz = (10.5 * zoom).clamp(8.0, 13.0);

                    div()
                        .id(("cfg-blk", bid))
                        .absolute()
                        .left(px(left))
                        .top(px(top))
                        .w(px(w))
                        .h(px(h))
                        .bg(c(theme::BG_PANEL))
                        .border_1()
                        .border_color(if is_sel {
                            c(theme::ACCENT)
                        } else {
                            c(theme::BORDER)
                        })
                        .rounded(px(4.0))
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                this.state.graph_selected_block = Some(bid);
                                this.state.current_va = bva;
                                cx.notify();
                            }),
                        )
                        // Block header
                        .child(
                            div()
                                .h(px(24.0 * zoom))
                                .px(px(8.0 * zoom))
                                .bg(if is_sel {
                                    c(theme::ACCENT_DIM)
                                } else {
                                    c(theme::BG_ELEVATED)
                                })
                                .border_b_1()
                                .border_color(c(theme::BORDER))
                                .flex()
                                .items_center()
                                .justify_between()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(hdr_sz))
                                .child(
                                    div()
                                        .text_color(c(theme::ACCENT))
                                        .child(format!("loc_{bva:x}")),
                                )
                                .child(
                                    div()
                                        .text_color(c(theme::TEXT_MUTED))
                                        .child(format!("B{bid}")),
                                ),
                        )
                        // Block instructions
                        .child(
                            div()
                                .flex_1()
                                .p(px(6.0 * zoom))
                                .flex()
                                .flex_col()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(font_sz))
                                .children(b.insns.into_iter().take(32).map(|ins| {
                                    let mc = match ins.kind {
                                        InsnKind::Call
                                        | InsnKind::Branch
                                        | InsnKind::CondBranch
                                        | InsnKind::Return => theme::SYN_CTRL,
                                        InsnKind::DataTransfer => theme::SYN_LOAD_STORE,
                                        InsnKind::Arithmetic => theme::SYN_ARITH,
                                        _ => theme::TEXT_PRIMARY,
                                    };
                                    div()
                                        .h(px(16.0 * zoom))
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0 * zoom))
                                        .overflow_x_hidden()
                                        .whitespace_nowrap()
                                        .child(
                                            div()
                                                .text_color(c(theme::SYN_ADDRESS))
                                                .child(format!("{:x}", ins.va)),
                                        )
                                        .child(
                                            div()
                                                .text_color(c(mc))
                                                .child(ins.mnemonic),
                                        )
                                        .child(
                                            div()
                                                .text_color(c(theme::TEXT_SECONDARY))
                                                .child(ins.operands),
                                        )
                                })),
                        )
                })),
        )
        .into_any_element()
}

fn graph_btn(
    id: &'static str,
    label: &'static str,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px(px(7.0))
        .py(px(1.0))
        .rounded(px(3.0))
        .bg(c(theme::BG_ELEVATED))
        .border_1()
        .border_color(c(theme::BORDER))
        .font_family(theme::FONT_MONO)
        .text_size(px(10.5))
        .text_color(c(theme::TEXT_PRIMARY))
        .cursor_pointer()
        .hover(|s| s.bg(c(theme::BG_HOVER)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}
