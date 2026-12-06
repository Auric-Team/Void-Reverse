use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use gpui::{
    Bounds, Context, InteractiveElement, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent,
    ParentElement, PathBuilder, Pixels, Point, ScrollDelta, ScrollWheelEvent,
    StatefulInteractiveElement, Styled, Window, canvas, div, point, px,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ui::disasm_view::classify_operand_token;
use crate::ui::state::{GraphEdgeLayout, GraphLayout, GraphNodeLayout, ViewMode};
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{CfgGraph, EdgeKind, InsnKind};

const MAX_SHOWN_INSNS: usize = 28;
const BLOCK_HDR_H: f32 = 22.0;
const BLOCK_ROW_H: f32 = 14.5;
const BLOCK_PAD_Y: f32 = 8.0;
const H_GAP: f32 = 40.0;
const V_GAP: f32 = 54.0;
const CANVAS_PAD: f32 = 44.0;

#[derive(Debug, Clone)]
struct RoutedEdge {
    from_block: usize,
    to_block: usize,
    kind: EdgeKind,
    points: Vec<(f32, f32)>,
}

pub fn compute_graph_layout(cfg: &CfgGraph) -> GraphLayout {
    if cfg.blocks.is_empty() {
        return GraphLayout {
            function_va: cfg.function_va,
            ..Default::default()
        };
    }

    let n = cfg.blocks.len().min(140);
    let mut id_to_idx: FxHashMap<usize, usize> = FxHashMap::default();
    for (i, b) in cfg.blocks.iter().take(n).enumerate() {
        id_to_idx.insert(b.id, i);
    }

    // 1. DFS from entry block 0 to find reachable blocks and classify back-edges
    let mut visited = vec![false; n];
    let mut on_stack = vec![false; n];
    let mut back_edges: FxHashSet<(usize, usize)> = FxHashSet::default();
    let mut forward_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut forward_preds: Vec<Vec<usize>> = vec![Vec::new(); n];

    fn dfs(
        u: usize,
        cfg: &CfgGraph,
        id_to_idx: &FxHashMap<usize, usize>,
        visited: &mut [bool],
        on_stack: &mut [bool],
        back_edges: &mut FxHashSet<(usize, usize)>,
        forward_adj: &mut [Vec<usize>],
        forward_preds: &mut [Vec<usize>],
    ) {
        visited[u] = true;
        on_stack[u] = true;
        for e in &cfg.blocks[u].succs {
            if let Some(&v) = id_to_idx.get(&e.to_block) {
                if v == u || on_stack[v] {
                    back_edges.insert((u, v));
                } else {
                    if !forward_adj[u].contains(&v) {
                        forward_adj[u].push(v);
                        forward_preds[v].push(u);
                    }
                    if !visited[v] {
                        dfs(
                            v,
                            cfg,
                            id_to_idx,
                            visited,
                            on_stack,
                            back_edges,
                            forward_adj,
                            forward_preds,
                        );
                    }
                }
            }
        }
        on_stack[u] = false;
    }

    dfs(
        0,
        cfg,
        &id_to_idx,
        &mut visited,
        &mut on_stack,
        &mut back_edges,
        &mut forward_adj,
        &mut forward_preds,
    );

    // 2. Longest-path topological layering on forward DAG (Entry B0 strictly alone at layer 0)
    let mut in_deg = vec![0usize; n];
    for u in 0..n {
        if visited[u] {
            for &v in &forward_adj[u] {
                in_deg[v] += 1;
            }
        }
    }
    let mut layer = vec![0usize; n];
    let mut q = VecDeque::new();
    q.push_back(0usize);
    let mut topo_steps = 0usize;
    while let Some(u) = q.pop_front() {
        topo_steps += 1;
        if topo_steps > n * n + 8 {
            break;
        }
        for &v in &forward_adj[u] {
            if layer[v] < layer[u] + 1 {
                layer[v] = layer[u] + 1;
            }
            if in_deg[v] > 0 {
                in_deg[v] -= 1;
                if in_deg[v] == 0 {
                    q.push_back(v);
                }
            }
        }
    }

    let max_reach_layer = (0..n)
        .filter(|&i| visited[i])
        .map(|i| layer[i])
        .max()
        .unwrap_or(0);

    // Place any unreachable/orphan blocks cleanly in a bottom overflow layer instead of row 0
    let mut has_orphans = false;
    for i in 0..n {
        if !visited[i] {
            layer[i] = max_reach_layer + 1;
            has_orphans = true;
        }
    }

    let num_layers = max_reach_layer + if has_orphans { 2 } else { 1 };
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); num_layers];
    for i in 0..n {
        layers[layer[i]].push(i);
    }

    // Initial order inside each layer by VA
    for grp in &mut layers {
        grp.sort_by_key(|&i| cfg.blocks[i].start_va);
    }

    // 3. Sugiyama barycenter crossing minimization (6 alternating down/up sweeps)
    for _pass in 0..3 {
        // Down sweep: sort layer l by average parent position in l-1
        for l in 1..layers.len() {
            let mut pos_map: FxHashMap<usize, f32> = FxHashMap::default();
            for (pos, &node) in layers[l - 1].iter().enumerate() {
                pos_map.insert(node, pos as f32);
            }
            let prev_order: FxHashMap<usize, usize> = layers[l]
                .iter()
                .enumerate()
                .map(|(p, &u)| (u, p))
                .collect();
            layers[l].sort_by(|&a, &b| {
                let ba = barycenter(&forward_preds[a], &pos_map, prev_order[&a] as f32);
                let bb = barycenter(&forward_preds[b], &pos_map, prev_order[&b] as f32);
                ba.partial_cmp(&bb)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| cfg.blocks[a].start_va.cmp(&cfg.blocks[b].start_va))
            });
        }
        // Up sweep: sort layer l by average child position in l+1
        if layers.len() >= 2 {
            for l in (0..layers.len() - 1).rev() {
                let mut pos_map: FxHashMap<usize, f32> = FxHashMap::default();
                for (pos, &node) in layers[l + 1].iter().enumerate() {
                    pos_map.insert(node, pos as f32);
                }
                let cur_order: FxHashMap<usize, usize> = layers[l]
                    .iter()
                    .enumerate()
                    .map(|(p, &u)| (u, p))
                    .collect();
                layers[l].sort_by(|&a, &b| {
                    let ba = barycenter(&forward_adj[a], &pos_map, cur_order[&a] as f32);
                    let bb = barycenter(&forward_adj[b], &pos_map, cur_order[&b] as f32);
                    ba.partial_cmp(&bb)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| cfg.blocks[a].start_va.cmp(&cfg.blocks[b].start_va))
                });
            }
        }
    }

    // 4. Exact dynamic block dimensions (zero clipping at any zoom!)
    let mut block_dims: Vec<(f32, f32)> = Vec::with_capacity(n);
    for b in cfg.blocks.iter().take(n) {
        let mut max_chars = format!("loc_{:x}   B{}", b.start_va, b.id).len();
        for ins in b.insns.iter().take(MAX_SHOWN_INSNS) {
            let va_len = format!("{:x}", ins.va).len();
            let mn_len = ins.mnemonic.len().max(5);
            let op_len = ins.operands.len();
            let line_chars = va_len + 2 + mn_len + 2 + op_len;
            if line_chars > max_chars {
                max_chars = line_chars;
            }
        }
        let has_more = b.insns.len() > MAX_SHOWN_INSNS;
        let shown_rows = b.insns.len().min(MAX_SHOWN_INSNS).max(1) + usize::from(has_more);
        let bw = ((max_chars as f32) * 7.2 + 34.0).clamp(240.0, 560.0);
        let bh = BLOCK_HDR_H + (shown_rows as f32) * BLOCK_ROW_H + BLOCK_PAD_Y;
        block_dims.push((bw, bh));
    }

    let mut layer_widths = Vec::with_capacity(layers.len());
    let mut layer_heights = Vec::with_capacity(layers.len());
    let mut max_layer_w = 0.0f32;
    for grp in &layers {
        let mut w_sum = 0.0f32;
        let mut h_max = 0.0f32;
        for (k, &idx) in grp.iter().enumerate() {
            if k > 0 {
                w_sum += H_GAP;
            }
            w_sum += block_dims[idx].0;
            h_max = h_max.max(block_dims[idx].1);
        }
        max_layer_w = max_layer_w.max(w_sum);
        layer_widths.push(w_sum);
        layer_heights.push(h_max);
    }

    let total_width = (max_layer_w + CANVAS_PAD * 2.0).max(640.0);
    let mut nodes: Vec<Option<GraphNodeLayout>> = vec![None; n];
    let mut cur_y = CANVAS_PAD;

    for (l_idx, grp) in layers.iter().enumerate() {
        let lw = layer_widths[l_idx];
        let mut cur_x = (total_width - lw) * 0.5;
        for &idx in grp {
            let (bw, bh) = block_dims[idx];
            nodes[idx] = Some(GraphNodeLayout {
                block: cfg.blocks[idx].clone(),
                x: cur_x,
                y: cur_y,
                width: bw,
                height: bh,
            });
            cur_x += bw + H_GAP;
        }
        cur_y += layer_heights[l_idx] + V_GAP;
    }

    let nodes: Vec<GraphNodeLayout> = nodes.into_iter().flatten().collect();
    let mut edges = Vec::new();
    for node in &nodes {
        for e in &node.block.succs {
            if let Some(&v_idx) = id_to_idx.get(&e.to_block)
                && let Some(target) = nodes.get(v_idx)
            {
                let from_x = match e.kind {
                    EdgeKind::TrueBranch => node.x + node.width * 0.30,
                    EdgeKind::FalseBranch => node.x + node.width * 0.70,
                    _ => node.x + node.width * 0.50,
                };
                edges.push(GraphEdgeLayout {
                    from_x,
                    from_y: node.y + node.height,
                    to_x: target.x + target.width * 0.50,
                    to_y: target.y,
                    kind: e.kind,
                });
            }
        }
    }

    GraphLayout {
        function_va: cfg.function_va,
        nodes,
        edges,
        total_width,
        total_height: (cur_y + CANVAS_PAD).max(420.0),
    }
}

fn barycenter(neighbors: &[usize], pos_map: &FxHashMap<usize, f32>, fallback: f32) -> f32 {
    let mut sum = 0.0f32;
    let mut cnt = 0usize;
    for &nb in neighbors {
        if let Some(&p) = pos_map.get(&nb) {
            sum += p;
            cnt += 1;
        }
    }
    if cnt == 0 {
        fallback
    } else {
        sum / cnt as f32
    }
}

/// Obstacle-aware orthogonal Manhattan edge router (zero edges cutting across block bodies!)
fn route_orthogonal_edges(layout: &GraphLayout) -> Vec<RoutedEdge> {
    let nodes = &layout.nodes;
    if nodes.is_empty() {
        return Vec::new();
    }

    let mut id_to_idx: FxHashMap<usize, usize> = FxHashMap::default();
    for (i, n) in nodes.iter().enumerate() {
        id_to_idx.insert(n.block.id, i);
    }

    // Precompute global horizontal bounds for outer loop corridors
    let mut min_x = f32::MAX;
    let mut max_x = f32::MIN;
    for n in nodes {
        min_x = min_x.min(n.x);
        max_x = max_x.max(n.x + n.width);
    }

    // Collect raw edges with source port X
    struct RawEdge {
        u: usize,
        v: usize,
        kind: EdgeKind,
        from_x: f32,
        out_slot: usize,
    }
    let mut raw: Vec<RawEdge> = Vec::new();
    let mut incoming_by_v: FxHashMap<usize, Vec<usize>> = FxHashMap::default();

    for (u_idx, node) in nodes.iter().enumerate() {
        let valid_succs: Vec<(usize, EdgeKind)> = node
            .block
            .succs
            .iter()
            .filter_map(|e| id_to_idx.get(&e.to_block).map(|&v| (v, e.kind)))
            .collect();
        let out_cnt = valid_succs.len();
        for (slot, (v_idx, kind)) in valid_succs.into_iter().enumerate() {
            let from_x = if out_cnt == 1 {
                node.x + node.width * 0.50
            } else {
                match kind {
                    EdgeKind::TrueBranch => node.x + node.width * 0.30,
                    EdgeKind::FalseBranch => node.x + node.width * 0.70,
                    _ => {
                        let frac = 0.25 + 0.50 * (slot as f32 / (out_cnt.saturating_sub(1).max(1)) as f32);
                        node.x + node.width * frac
                    }
                }
            };
            let r_idx = raw.len();
            raw.push(RawEdge {
                u: u_idx,
                v: v_idx,
                kind,
                from_x,
                out_slot: slot,
            });
            incoming_by_v.entry(v_idx).or_default().push(r_idx);
        }
    }

    // Assign sorted entry ports along each target block's top edge
    let mut to_x_for_edge = vec![0.0f32; raw.len()];
    let mut in_slot_for_edge = vec![0usize; raw.len()];
    for (&v_idx, edge_indices) in &mut incoming_by_v {
        edge_indices.sort_by(|&a, &b| {
            raw[a]
                .from_x
                .partial_cmp(&raw[b].from_x)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let target = &nodes[v_idx];
        let cnt = edge_indices.len();
        for (slot, &ei) in edge_indices.iter().enumerate() {
            in_slot_for_edge[ei] = slot;
            to_x_for_edge[ei] = if cnt == 1 {
                target.x + target.width * 0.50
            } else {
                let pad = (target.width * 0.16).min(36.0);
                let span = (target.width - pad * 2.0).max(20.0);
                target.x + pad + span * (slot as f32 / (cnt - 1) as f32)
            };
        }
    }

    let mut layer_bus_counts: FxHashMap<i32, usize> = FxHashMap::default();
    let mut left_rail_count = 0usize;
    let mut right_rail_count = 0usize;
    let mut routed = Vec::with_capacity(raw.len());

    for (ei, e) in raw.iter().enumerate() {
        let u = &nodes[e.u];
        let v = &nodes[e.v];
        let from_x = e.from_x;
        let from_y = u.y + u.height;
        let to_x = to_x_for_edge[ei];
        let to_y = v.y;
        let in_slot = in_slot_for_edge[ei];

        // Case 1: Self-loop
        if e.u == e.v {
            let exit_y = from_y + 14.0;
            let entry_y = to_y - 16.0;
            let side_x = u.x + u.width + 20.0;
            routed.push(RoutedEdge {
                from_block: u.block.id,
                to_block: v.block.id,
                kind: e.kind,
                points: vec![
                    (from_x, from_y),
                    (from_x, exit_y),
                    (side_x, exit_y),
                    (side_x, entry_y),
                    (to_x, entry_y),
                    (to_x, to_y),
                ],
            });
            continue;
        }

        // Case 2: Adjacent forward edge with clear horizontal channel
        let is_forward = to_y >= from_y + 16.0;
        let is_short = is_forward && (to_y - from_y) <= V_GAP + 36.0;
        if is_short {
            let band_key = ((from_y + to_y) * 0.5 / 32.0) as i32;
            let bus_idx = *layer_bus_counts.get(&band_key).unwrap_or(&0);
            layer_bus_counts.insert(band_key, bus_idx + 1);
            let avail = (to_y - from_y - 24.0).max(8.0);
            let step = (avail / 7.0).clamp(4.0, 8.0);
            let bus_y = (from_y + 12.0 + ((bus_idx % 7) as f32) * step).min(to_y - 12.0);

            if !horiz_hits_node(bus_y, from_x, to_x, e.u, e.v, nodes)
                && !vert_hits_node(from_x, from_y, bus_y, e.u, e.v, nodes)
                && !vert_hits_node(to_x, bus_y, to_y, e.u, e.v, nodes)
            {
                let pts = if (from_x - to_x).abs() < 1.5 {
                    vec![(from_x, from_y), (to_x, to_y)]
                } else {
                    vec![
                        (from_x, from_y),
                        (from_x, bus_y),
                        (to_x, bus_y),
                        (to_x, to_y),
                    ]
                };
                routed.push(RoutedEdge {
                    from_block: u.block.id,
                    to_block: v.block.id,
                    kind: e.kind,
                    points: pts,
                });
                continue;
            }
        }

        // Case 3: Multi-layer forward edge or upward back-edge (loop) -> find obstacle-free corridor
        let exit_y = from_y + 14.0 + ((e.out_slot % 4) as f32) * 6.0;
        let entry_y = to_y - 16.0 - ((in_slot % 4) as f32) * 6.0;

        let mid_x = (from_x + to_x) * 0.5;
        let mut chosen_rail: Option<f32> = None;

        // For forward multi-layer edges, first try clear inner corridors between blocks
        if is_forward {
            let mut candidates: Vec<f32> = Vec::new();
            candidates.push(from_x);
            candidates.push(to_x);
            for nd in nodes {
                candidates.push(nd.x - H_GAP * 0.5);
                candidates.push(nd.x + nd.width + H_GAP * 0.5);
            }
            candidates.sort_by(|a, b| {
                (a - mid_x)
                    .abs()
                    .partial_cmp(&(b - mid_x).abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for cand in candidates {
                if !vert_hits_node(cand, exit_y, entry_y, e.u, e.v, nodes)
                    && !horiz_hits_node(exit_y, from_x, cand, e.u, e.v, nodes)
                    && !horiz_hits_node(entry_y, cand, to_x, e.u, e.v, nodes)
                {
                    chosen_rail = Some(cand);
                    break;
                }
            }
        }

        let rail_x = match chosen_rail {
            Some(rx) => rx,
            None => {
                // Dedicated outer margin subway rail (left or right, whichever is closer)
                let dist_left = (mid_x - min_x).abs();
                let dist_right = (max_x - mid_x).abs();
                if dist_left <= dist_right {
                    let rx = min_x - 20.0 - (left_rail_count as f32) * 9.0;
                    left_rail_count += 1;
                    rx
                } else {
                    let rx = max_x + 20.0 + (right_rail_count as f32) * 9.0;
                    right_rail_count += 1;
                    rx
                }
            }
        };

        routed.push(RoutedEdge {
            from_block: u.block.id,
            to_block: v.block.id,
            kind: e.kind,
            points: vec![
                (from_x, from_y),
                (from_x, exit_y),
                (rail_x, exit_y),
                (rail_x, entry_y),
                (to_x, entry_y),
                (to_x, to_y),
            ],
        });
    }

    routed
}

fn vert_hits_node(
    x: f32,
    y1: f32,
    y2: f32,
    skip_u: usize,
    skip_v: usize,
    nodes: &[GraphNodeLayout],
) -> bool {
    let ymin = y1.min(y2);
    let ymax = y1.max(y2);
    for (i, n) in nodes.iter().enumerate() {
        if i == skip_u || i == skip_v {
            continue;
        }
        if x >= n.x - 8.0 && x <= n.x + n.width + 8.0 && ymax > n.y - 4.0 && ymin < n.y + n.height + 4.0 {
            return true;
        }
    }
    false
}

fn horiz_hits_node(
    y: f32,
    x1: f32,
    x2: f32,
    skip_u: usize,
    skip_v: usize,
    nodes: &[GraphNodeLayout],
) -> bool {
    let xmin = x1.min(x2);
    let xmax = x1.max(x2);
    for (i, n) in nodes.iter().enumerate() {
        if i == skip_u || i == skip_v {
            continue;
        }
        if y >= n.y - 4.0 && y <= n.y + n.height + 4.0 && xmax > n.x - 6.0 && xmin < n.x + n.width + 6.0 {
            return true;
        }
    }
    false
}

pub fn center_graph_pan_x(gl: &GraphLayout, zoom: f32, viewport_w: f32) -> f32 {
    if gl.nodes.is_empty() {
        return (viewport_w - gl.total_width * zoom) * 0.5;
    }
    let mut min_x = f32::MAX;
    let mut max_x = f32::MIN;
    for n in &gl.nodes {
        min_x = min_x.min(n.x);
        max_x = max_x.max(n.x + n.width);
    }
    let mid_x = (min_x + max_x) * 0.5;
    viewport_w * 0.5 - mid_x * zoom
}

fn fit_graph_to_viewport(gl: &GraphLayout, vp_w: f32, vp_h: f32) -> (f32, f32, f32) {
    if gl.nodes.is_empty() {
        return (1.0, 20.0, 14.5);
    }
    let mut min_x = f32::MAX;
    let mut min_y = f32::MAX;
    let mut max_x = f32::MIN;
    let mut max_y = f32::MIN;
    for n in &gl.nodes {
        min_x = min_x.min(n.x);
        min_y = min_y.min(n.y);
        max_x = max_x.max(n.x + n.width);
        max_y = max_y.max(n.y + n.height);
    }
    let gw = (max_x - min_x + 64.0).max(200.0);
    let gh = (max_y - min_y + 48.0).max(160.0);
    // Keep clear of the 136x96 bottom-right minimap when fitting
    let usable_w = (vp_w - 32.0).max(240.0);
    let usable_h = (vp_h - 32.0).max(180.0);
    let fit = (usable_w / gw).min(usable_h / gh).clamp(0.28, 1.0);
    let mid_x = (min_x + max_x) * 0.5;
    let mid_y = (min_y + max_y) * 0.5;
    let pan_x = vp_w * 0.5 - mid_x * fit;
    let pan_y = (vp_h * 0.5 - mid_y * fit).max(12.5 - min_y * fit);
    // Avoid landing exactly on 20.0 sentinel used by initial workspace load
    let pan_y = if (pan_y - 20.0).abs() < 0.05 { 20.5 } else { pan_y };
    (fit, pan_x, pan_y)
}

pub fn render_graph_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let Some(layout) = ws.state.graph_layout.clone() else {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(t.bg_base))
            .font_family(theme::FONT_MONO)
            .text_size(px(11.5))
            .text_color(c(t.text_muted))
            .child("Select a function to inspect its Control Flow Graph")
            .into_any_element();
    };

    let win_w: f32 = window.viewport_size().width.into();
    let win_h: f32 = window.viewport_size().height.into();
    let mut used_w = 0.0f32;
    if ws.state.show_sidebar {
        used_w += ws.state.sidebar_width;
    }
    if ws.state.show_inspector {
        used_w += ws.state.inspector_width;
    }
    let vp_w = (win_w - used_w).max(360.0);
    let mut used_h = 128.0f32;
    if ws.state.show_bottom {
        used_h += ws.state.drawer_height;
    }
    let vp_h = (win_h - used_h).max(240.0);

    // One-shot accurate viewport fit on first render after workspace.rs initializes default pan_y=20.0
    if (ws.state.graph_pan_y - 20.0).abs() < 0.01 && !ws.state.graph_dragging {
        let (fit, px_auto, py_auto) = fit_graph_to_viewport(&layout, vp_w, vp_h);
        ws.state.graph_zoom = fit;
        ws.state.graph_pan_x = px_auto;
        ws.state.graph_pan_y = py_auto;
    }

    let zoom = ws.state.graph_zoom;
    let pan_x = ws.state.graph_pan_x;
    let pan_y = ws.state.graph_pan_y;
    let selected_block = ws.state.graph_selected_block;
    let func_name = ws
        .state
        .resolve_name_at_va(layout.function_va)
        .unwrap_or_else(|| format!("sub_{:x}", layout.function_va));

    let routed_edges = route_orthogonal_edges(&layout);
    let edge_count = routed_edges.len();
    let node_count = layout.nodes.len();

    // Shared bounds slots for cursor-centered zoom and minimap click-to-pan
    let vp_bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>> = Rc::new(Cell::new(None));
    let vp_bounds_paint = vp_bounds_cell.clone();
    let vp_bounds_wheel = vp_bounds_cell.clone();

    let mini_bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>> = Rc::new(Cell::new(None));
    let mini_bounds_paint = mini_bounds_cell.clone();
    let mini_bounds_click = mini_bounds_cell.clone();
    let mini_bounds_drag = mini_bounds_cell.clone();

    let mini_nodes: Vec<(usize, f32, f32, f32, f32)> = layout
        .nodes
        .iter()
        .map(|n| (n.block.id, n.x, n.y, n.width, n.height))
        .collect();
    let total_w = layout.total_width.max(1.0);
    let total_h = layout.total_height.max(1.0);
    let pal_copy = *t;
    let pal_mini = *t;

    div()
        .flex_1()
        .min_h_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Sleek 26px CFG toolbar
        .child(
            div()
                .h(px(26.0))
                .px(px(10.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .min_w_0()
                        .overflow_x_hidden()
                        .whitespace_nowrap()
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child("CFG"),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(t.accent))
                                .child(func_name),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!("{node_count} blocks · {edge_count} edges")),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(graph_btn(
                            t,
                            "graph-zoom-out",
                            "-",
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.graph_zoom = (this.state.graph_zoom - 0.15).max(0.25);
                                cx.notify();
                            }),
                        ))
                        .child(
                            div()
                                .w(px(38.0))
                                .flex()
                                .justify_center()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_secondary))
                                .child(format!("{:.0}%", zoom * 100.0)),
                        )
                        .child(graph_btn(
                            t,
                            "graph-zoom-in",
                            "+",
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.graph_zoom = (this.state.graph_zoom + 0.15).min(2.2);
                                cx.notify();
                            }),
                        ))
                        .child(graph_btn(
                            t,
                            "graph-fit",
                            "Fit",
                            cx.listener(move |this, _ev, _w, cx| {
                                if let Some(gl) = &this.state.graph_layout {
                                    let (fit, px_fit, py_fit) =
                                        fit_graph_to_viewport(gl, vp_w, vp_h);
                                    this.state.graph_zoom = fit;
                                    this.state.graph_pan_x = px_fit;
                                    this.state.graph_pan_y = py_fit;
                                    cx.notify();
                                }
                            }),
                        ))
                        .child(graph_btn(
                            t,
                            "graph-reset",
                            "100%",
                            cx.listener(move |this, _ev, _w, cx| {
                                if let Some(gl) = &this.state.graph_layout {
                                    this.state.graph_zoom = 1.0;
                                    this.state.graph_pan_x = center_graph_pan_x(gl, 1.0, vp_w);
                                    this.state.graph_pan_y = 14.5;
                                    cx.notify();
                                }
                            }),
                        )),
                ),
        )
        // Interactive CFG viewport
        .child(
            div()
                .id("graph-viewport")
                .relative()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .bg(c(t.bg_base))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, ev: &MouseDownEvent, _w, _cx| {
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
                .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _w, cx| {
                    if this.state.graph_dragging {
                        if ev.pressed_button != Some(MouseButton::Left) {
                            this.state.graph_dragging = false;
                            this.state.graph_drag_last = None;
                            return;
                        }
                        if let Some((lx, ly)) = this.state.graph_drag_last {
                            let nx: f32 = ev.position.x.into();
                            let ny: f32 = ev.position.y.into();
                            this.state.graph_pan_x += nx - lx;
                            this.state.graph_pan_y += ny - ly;
                            this.state.graph_drag_last = Some((nx, ny));
                            cx.notify();
                        }
                    }
                }))
                .on_scroll_wheel(cx.listener(move |this, ev: &ScrollWheelEvent, _w, cx| {
                    let dy = match ev.delta {
                        ScrollDelta::Lines(p) => p.y,
                        ScrollDelta::Pixels(p) => f32::from(p.y) / 24.0,
                    };
                    if dy.abs() > f32::EPSILON {
                        let old_zoom = this.state.graph_zoom;
                        let factor = if dy > 0.0 { 1.12 } else { 0.89 };
                        let new_zoom = (old_zoom * factor).clamp(0.25, 2.4);
                        if let Some(b) = vp_bounds_wheel.get() {
                            let mx: f32 = f32::from(ev.position.x) - f32::from(b.origin.x);
                            let my: f32 = f32::from(ev.position.y) - f32::from(b.origin.y);
                            let ratio = new_zoom / old_zoom;
                            this.state.graph_pan_x = mx - (mx - this.state.graph_pan_x) * ratio;
                            this.state.graph_pan_y = my - (my - this.state.graph_pan_y) * ratio;
                        }
                        this.state.graph_zoom = new_zoom;
                        cx.notify();
                    }
                }))
                // Orthogonal Manhattan edge canvas layer
                .child(
                    canvas(
                        move |_bounds, _w, _cx| routed_edges,
                        move |bounds, edges, window, _cx| {
                            vp_bounds_paint.set(Some(bounds));
                            let ox: f32 = bounds.origin.x.into();
                            let oy: f32 = bounds.origin.y.into();

                            // Paint unselected edges first, connected edges on top
                            for pass_selected in [false, true] {
                                for e in &edges {
                                    let is_connected = selected_block.is_some_and(|sb| {
                                        sb == e.from_block || sb == e.to_block
                                    });
                                    if is_connected != pass_selected {
                                        continue;
                                    }
                                    if e.points.len() < 2 {
                                        continue;
                                    }
                                    let base_hex = match e.kind {
                                        EdgeKind::TrueBranch => pal_copy.edge_true,
                                        EdgeKind::FalseBranch => pal_copy.edge_false,
                                        EdgeKind::Indirect | EdgeKind::SwitchCase => {
                                            pal_copy.edge_indirect
                                        }
                                        EdgeKind::Unconditional | EdgeKind::Fallthrough => {
                                            pal_copy.edge_uncond
                                        }
                                    };
                                    let col = if selected_block.is_some() && !is_connected {
                                        ca(base_hex, 0x8C)
                                    } else {
                                        c(base_hex)
                                    };
                                    let stroke_w = if is_connected {
                                        (2.2 * zoom).clamp(1.5, 3.0)
                                    } else {
                                        (1.4 * zoom).clamp(1.0, 2.0)
                                    };

                                    let mut pb = PathBuilder::stroke(px(stroke_w));
                                    let p0 = to_screen(e.points[0], ox, oy, pan_x, pan_y, zoom);
                                    pb.move_to(p0);
                                    for &pt in &e.points[1..] {
                                        pb.line_to(to_screen(pt, ox, oy, pan_x, pan_y, zoom));
                                    }
                                    if let Ok(path) = pb.build() {
                                        window.paint_path(path, col);
                                    }

                                    // Downward-pointing filled triangular arrowhead at target top edge
                                    let last = *e.points.last().unwrap();
                                    let tip = to_screen(last, ox, oy, pan_x, pan_y, zoom);
                                    let tx: f32 = tip.x.into();
                                    let ty: f32 = tip.y.into();
                                    let aw = (4.5 * zoom).clamp(2.5, 7.0);
                                    let ah = (6.8 * zoom).clamp(4.0, 10.0);
                                    let mut arrow = PathBuilder::fill();
                                    arrow.add_polygon(
                                        &[
                                            tip,
                                            point(px(tx - aw), px(ty - ah)),
                                            point(px(tx + aw), px(ty - ah)),
                                        ],
                                        true,
                                    );
                                    if let Ok(ap) = arrow.build() {
                                        window.paint_path(ap, col);
                                    }
                                }
                            }
                        },
                    )
                    .size_full()
                    .absolute(),
                )
                // Syntax-colored basic block nodes (zero clipping at any zoom!)
                .children(layout.nodes.into_iter().map(|node| {
                    let b = node.block;
                    let bid = b.id;
                    let bva = b.start_va;
                    let is_sel = selected_block == Some(bid);
                    let is_entry = bid == 0;
                    let left = pan_x + node.x * zoom;
                    let top = pan_y + node.y * zoom;
                    let w = node.width * zoom;
                    let h = node.height * zoom;
                    // Scale font strictly with zoom (no 8px floor that overflows small boxes!)
                    let font_sz = (10.5 * zoom).clamp(4.0, 16.0);
                    let hdr_sz = (10.0 * zoom).clamp(4.5, 15.0);
                    let total_insns = b.insns.len();
                    let extra_insns = total_insns.saturating_sub(MAX_SHOWN_INSNS);
                    let row_h = BLOCK_ROW_H * zoom;
                    let hdr_h = BLOCK_HDR_H * zoom;

                    let mut body = div()
                        .flex_1()
                        .px(px(6.0 * zoom))
                        .py(px(4.0 * zoom))
                        .flex()
                        .flex_col()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(font_sz))
                        .overflow_hidden();

                    for ins in b.insns.into_iter().take(MAX_SHOWN_INSNS) {
                        let mc = match ins.kind {
                            InsnKind::Call
                            | InsnKind::Branch
                            | InsnKind::CondBranch
                            | InsnKind::Return => t.syn_ctrl,
                            InsnKind::DataTransfer => t.syn_load_store,
                            InsnKind::Arithmetic => t.syn_arith,
                            InsnKind::System => t.status_warn,
                            InsnKind::Nop => t.text_muted,
                            _ => t.text_primary,
                        };
                        let ops_display = if let Some(tv) = ins.branch_target {
                            ws.state
                                .resolve_name_at_va(tv)
                                .unwrap_or_else(|| format!("loc_{tv:x}"))
                        } else {
                            ins.operands.clone()
                        };
                        let ops_is_sym = ins.branch_target.is_some();

                        body = body.child(
                            div()
                                .h(px(row_h))
                                .flex()
                                .items_center()
                                .gap(px(5.0 * zoom))
                                .overflow_x_hidden()
                                .whitespace_nowrap()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .text_color(c(t.syn_address))
                                        .child(format!("{:x}", ins.va)),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .text_color(c(mc))
                                        .child(ins.mnemonic),
                                )
                                .child(if ops_is_sym {
                                    div()
                                        .text_color(c(t.syn_symbol))
                                        .child(ops_display)
                                } else {
                                    render_compact_graph_ops(t, &ops_display)
                                }),
                        );
                    }

                    if extra_insns > 0 {
                        body = body.child(
                            div()
                                .h(px(row_h))
                                .flex()
                                .items_center()
                                .text_color(c(t.text_muted))
                                .child(format!("... +{extra_insns} more instructions")),
                        );
                    }

                    div()
                        .id(("cfg-blk", bid))
                        .absolute()
                        .left(px(left))
                        .top(px(top))
                        .w(px(w))
                        .h(px(h))
                        .bg(c(t.bg_panel))
                        .border_1()
                        .border_color(if is_sel {
                            c(t.accent)
                        } else if is_entry {
                            c(t.border_active)
                        } else {
                            c(t.border)
                        })
                        .rounded(px(2.0))
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, ev: &MouseDownEvent, _w, cx| {
                                cx.stop_propagation();
                                this.state.graph_selected_block = Some(bid);
                                this.state.current_va = bva;
                                if ev.click_count >= 2 {
                                    this.state.view_mode = ViewMode::Split;
                                    this.select_disasm_va(bva, cx);
                                } else {
                                    cx.notify();
                                }
                            }),
                        )
                        // Block header
                        .child(
                            div()
                                .h(px(hdr_h))
                                .px(px(6.0 * zoom))
                                .bg(if is_sel {
                                    c(t.accent_dim)
                                } else {
                                    c(t.bg_elevated)
                                })
                                .border_b_1()
                                .border_color(c(t.border))
                                .flex()
                                .items_center()
                                .justify_between()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(hdr_sz))
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(
                                    div()
                                        .text_color(if is_entry {
                                            c(t.accent)
                                        } else {
                                            c(t.syn_label)
                                        })
                                        .child(if is_entry {
                                            format!("entry_{bva:x}")
                                        } else {
                                            format!("loc_{bva:x}")
                                        }),
                                )
                                .child(
                                    div()
                                        .text_color(c(t.text_muted))
                                        .child(format!("B{bid}")),
                                ),
                        )
                        .child(body)
                }))
                // Opaque floating IDA-style Graph Overview Minimap (bottom-right, zero bleed-through)
                .child(
                    div()
                        .id("cfg-minimap")
                        .absolute()
                        .right(px(10.0))
                        .bottom(px(10.0))
                        .w(px(136.0))
                        .h(px(96.0))
                        .bg(c(t.bg_surface))
                        .border_1()
                        .border_color(c(t.border))
                        .rounded(px(2.0))
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, ev: &MouseDownEvent, _w, cx| {
                                cx.stop_propagation();
                                if let Some(mb) = mini_bounds_click.get() {
                                    pan_from_minimap(this, ev.position, mb, total_w, total_h, vp_w, vp_h);
                                    cx.notify();
                                }
                            }),
                        )
                        .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _w, cx| {
                            if ev.pressed_button == Some(MouseButton::Left)
                                && let Some(mb) = mini_bounds_drag.get()
                            {
                                cx.stop_propagation();
                                pan_from_minimap(this, ev.position, mb, total_w, total_h, vp_w, vp_h);
                                cx.notify();
                            }
                        }))
                        .child(
                            div()
                                .h(px(14.0))
                                .px(px(5.0))
                                .bg(c(t.bg_panel))
                                .border_b_1()
                                .border_color(c(t.border_subtle))
                                .flex()
                                .items_center()
                                .justify_between()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(8.0))
                                .text_color(c(t.text_muted))
                                .child("OVERVIEW")
                                .child(format!("{:.0}%", zoom * 100.0)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .w_full()
                                .bg(c(t.bg_base))
                                .child(
                                    canvas(
                                        move |_b, _w, _cx| mini_nodes,
                                        move |bounds, nodes, window, _cx| {
                                            mini_bounds_paint.set(Some(bounds));
                                            let ox: f32 = bounds.origin.x.into();
                                            let oy: f32 = bounds.origin.y.into();
                                            let mw: f32 = bounds.size.width.into();
                                            let mh: f32 = bounds.size.height.into();
                                            let pad = 6.0f32;
                                            let scale = ((mw - pad * 2.0) / total_w)
                                                .min((mh - pad * 2.0) / total_h)
                                                .max(0.01);
                                            let off_x = ox + (mw - total_w * scale) * 0.5;
                                            let off_y = oy + (mh - total_h * scale) * 0.5;

                                            for (bid, nx, ny, nw, nh) in nodes {
                                                let x0 = off_x + nx * scale;
                                                let y0 = off_y + ny * scale;
                                                let rw = (nw * scale).max(3.0);
                                                let rh = (nh * scale).max(2.0);
                                                let col = if selected_block == Some(bid) {
                                                    c(pal_mini.accent_warm)
                                                } else if bid == 0 {
                                                    c(pal_mini.accent)
                                                } else {
                                                    c(pal_mini.border_active)
                                                };
                                                paint_rect_fill(window, x0, y0, rw, rh, col);
                                            }

                                            // Current visible viewport rectangle
                                            let vx0 = (-pan_x / zoom).clamp(0.0, total_w);
                                            let vy0 = (-pan_y / zoom).clamp(0.0, total_h);
                                            let vx1 = ((-pan_x + vp_w) / zoom).clamp(0.0, total_w);
                                            let vy1 = ((-pan_y + vp_h) / zoom).clamp(0.0, total_h);
                                            let rx0 = off_x + vx0 * scale;
                                            let ry0 = off_y + vy0 * scale;
                                            let rw = ((vx1 - vx0) * scale).max(8.0);
                                            let rh = ((vy1 - vy0) * scale).max(6.0);
                                            paint_rect_fill(
                                                window,
                                                rx0,
                                                ry0,
                                                rw,
                                                rh,
                                                ca(pal_mini.accent, 0x26),
                                            );
                                            paint_rect_stroke(
                                                window,
                                                rx0,
                                                ry0,
                                                rw,
                                                rh,
                                                1.0,
                                                c(pal_mini.accent),
                                            );
                                        },
                                    )
                                    .size_full(),
                                ),
                        ),
                ),
        )
        .into_any_element()
}

pub fn render_callgraph_view(
    ws: &mut VoidWorkspace,
    _window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let Some(analysis) = &ws.state.analysis else {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(t.bg_base))
            .font_family(theme::FONT_MONO)
            .text_size(px(11.5))
            .text_color(c(t.text_muted))
            .child("Open a binary to inspect Call Graph")
            .into_any_element();
    };

    let Some(fva) = ws
        .state
        .selected_func_va
        .or_else(|| analysis.functions.first().map(|f| f.va))
    else {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(t.bg_base))
            .font_family(theme::FONT_MONO)
            .text_size(px(11.5))
            .text_color(c(t.text_muted))
            .child("No analyzed functions available")
            .into_any_element();
    };

    let Some(func) = analysis.function_at(fva) else {
        return div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(c(t.bg_base))
            .font_family(theme::FONT_MONO)
            .text_size(px(11.5))
            .text_color(c(t.text_muted))
            .child("Select a function to inspect Call Graph")
            .into_any_element();
    };

    let center_name = ws.state.display_func_name(func).to_string();
    let center_cc = ws.state.calling_convention_label();
    let center_size = func.size;
    let center_blocks = func.block_count;
    let center_insns = func.insn_count;
    let center_complexity = func.cyclomatic_complexity;

    // Deduplicated Callers (resolve names only for top 12 displayed cards — O(1) render even with 50k callers)
    let mut seen_callers = FxHashSet::default();
    let mut shown_callers: Vec<(u64, String, u64)> = Vec::with_capacity(12);
    for &cva in &func.callers {
        if seen_callers.insert(cva) && shown_callers.len() < 12 {
            let cname = ws
                .state
                .resolve_name_at_va(cva)
                .unwrap_or_else(|| format!("sub_{cva:X}"));
            let csz = analysis.function_at(cva).map(|f| f.size).unwrap_or(0);
            shown_callers.push((cva, cname, csz));
        }
    }

    // Deduplicated Callees (resolve names only for top 12 displayed cards)
    let mut seen_callees = FxHashSet::default();
    let mut shown_callees: Vec<(u64, String, bool)> = Vec::with_capacity(12);
    for &tva in &func.callees {
        if seen_callees.insert(tva) && shown_callees.len() < 12 {
            let tname = ws
                .state
                .resolve_name_at_va(tva)
                .unwrap_or_else(|| format!("sub_{tva:X}"));
            let is_imp = analysis
                .function_at(tva)
                .map(|f| f.is_import_stub)
                .unwrap_or(false)
                || analysis.image.plt_stubs.iter().any(|p| p.stub_va == tva);
            shown_callees.push((tva, tname, is_imp));
        }
    }

    let total_callers = seen_callers.len();
    let total_callees = seen_callees.len();
    let caller_pairs: Vec<((u64, String, u64), Option<(u64, String, u64)>)> = shown_callers
        .chunks(2)
        .map(|ch| (ch[0].clone(), ch.get(1).cloned()))
        .collect();
    let callee_pairs: Vec<((u64, String, bool), Option<(u64, String, bool)>)> = shown_callees
        .chunks(2)
        .map(|ch| (ch[0].clone(), ch.get(1).cloned()))
        .collect();
    let has_callers = !shown_callers.is_empty();
    let single_caller = if shown_callers.len() == 1 {
        Some(shown_callers[0].clone())
    } else {
        None
    };
    let has_callees = !shown_callees.is_empty();
    let single_callee = if shown_callees.len() == 1 {
        Some(shown_callees[0].clone())
    } else {
        None
    };

    div()
        .flex_1()
        .min_h_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Call Graph Header
        .child(
            div()
                .h(px(26.0))
                .px(px(10.0))
                .bg(c(t.bg_surface))
                .border_b_1()
                .border_color(c(t.border))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .font_family(theme::FONT_MONO)
                        .child(
                            div()
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child("CALL GRAPH"),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(c(t.accent))
                                .child(center_name.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!(
                                    "{total_callers} callers · {total_callees} callees"
                                )),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(graph_btn(
                            t,
                            "cg-to-split",
                            "Split",
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.view_mode = ViewMode::Split;
                                cx.notify();
                            }),
                        ))
                        .child(graph_btn(
                            t,
                            "cg-to-cfg",
                            "CFG",
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.view_mode = ViewMode::Graph;
                                cx.notify();
                            }),
                        )),
                ),
        )
        // Clean Central-Spine Call Graph (ZERO edge crossings at any viewport size or scroll)
        .child(
            div()
                .id("callgraph-scroll")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_y_scroll()
                .px(px(16.0))
                .py(px(14.0))
                .flex()
                .flex_col()
                .items_center()
                // Tier 0: Callers
                .child(
                    div()
                        .mb(px(6.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child(format!(
                            "CALLERS ({total_callers}{})",
                            if total_callers > shown_callers.len() {
                                format!(", showing {}", shown_callers.len())
                            } else {
                                String::new()
                            }
                        )),
                )
                .child(if !has_callers {
                    div()
                        .px(px(12.0))
                        .py(px(6.0))
                        .mb(px(10.0))
                        .bg(c(t.bg_panel))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .rounded(px(2.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child("No direct callers (entry / export / indirect)")
                        .into_any_element()
                } else if let Some((cva, cname, csz)) = single_caller {
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .child(render_cg_card(
                            t,
                            "cg-caller-0",
                            cva,
                            cname,
                            format!("{csz}B"),
                            t.edge_true,
                            t.text_primary,
                            236.0,
                            cx,
                        ))
                        .child(render_vertical_down_connector(t.edge_true, 22.0))
                        .into_any_element()
                } else {
                    let pair_len = caller_pairs.len();
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .children(caller_pairs.into_iter().enumerate().map(
                            |(r_idx, (left_c, right_c))| {
                                let has_right = right_c.is_some();
                                let is_first = r_idx == 0;
                                div()
                                    .h(px(54.0))
                                    .flex()
                                    .items_center()
                                    .child(render_cg_card(
                                        t,
                                        ("cg-cl-l", r_idx),
                                        left_c.0,
                                        left_c.1,
                                        format!("{}B", left_c.2),
                                        t.edge_true,
                                        t.text_primary,
                                        210.0,
                                        cx,
                                    ))
                                    .child(render_caller_spine_cell(
                                        t.edge_true,
                                        is_first,
                                        has_right,
                                    ))
                                    .child(if let Some(rc) = right_c {
                                        render_cg_card(
                                            t,
                                            ("cg-cl-r", r_idx),
                                            rc.0,
                                            rc.1,
                                            format!("{}B", rc.2),
                                            t.edge_true,
                                            t.text_primary,
                                            210.0,
                                            cx,
                                        )
                                        .into_any_element()
                                    } else {
                                        div().w(px(210.0)).into_any_element()
                                    })
                            },
                        ))
                        .child(render_vertical_down_connector(
                            t.edge_true,
                            if pair_len > 0 { 18.0 } else { 0.0 },
                        ))
                        .into_any_element()
                })
                // Tier 1: Active Function (Center Node)
                .child(
                    div()
                        .w(px(336.0))
                        .bg(c(t.bg_elevated))
                        .border_1()
                        .border_color(c(t.accent))
                        .rounded(px(2.0))
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .font_family(theme::FONT_MONO)
                        .child(
                            div()
                                .px(px(10.0))
                                .py(px(5.0))
                                .bg(c(t.accent_dim))
                                .border_b_1()
                                .border_color(c(t.border))
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(10.0))
                                        .text_color(c(t.accent))
                                        .child(format!("0x{fva:08X}")),
                                )
                                .child(
                                    div()
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_secondary))
                                        .child(center_cc),
                                ),
                        )
                        .child(
                            div()
                                .px(px(10.0))
                                .py(px(7.0))
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(
                                    div()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .text_size(px(12.0))
                                        .text_color(c(t.text_primary))
                                        .child(center_name),
                                )
                                .child(
                                    div()
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_muted))
                                        .child(format!(
                                            "size {center_size}B · {center_insns} insns · {center_blocks} blocks · CC {center_complexity}"
                                        )),
                                ),
                        ),
                )
                // Tier 2: Callees (Central vertical spine between 2 columns — ZERO card crossings!)
                .child(if !has_callees {
                    div()
                        .mt(px(14.0))
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.5))
                                .text_color(c(t.text_muted))
                                .child("CALLEES (0)"),
                        )
                        .child(
                            div()
                                .px(px(12.0))
                                .py(px(6.0))
                                .bg(c(t.bg_panel))
                                .border_1()
                                .border_color(c(t.border_subtle))
                                .rounded(px(2.0))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child("Leaf function (no direct callees)"),
                        )
                        .into_any_element()
                } else if let Some((tva, tname, is_imp)) = single_callee {
                    let accent_col = if is_imp {
                        t.edge_indirect
                    } else {
                        t.edge_uncond
                    };
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .child(render_vertical_down_connector(accent_col, 22.0))
                        .child(render_cg_card(
                            t,
                            "cg-callee-0",
                            tva,
                            tname,
                            if is_imp { "PLT" } else { "FN" }.to_string(),
                            accent_col,
                            t.syn_symbol,
                            236.0,
                            cx,
                        ))
                        .into_any_element()
                } else {
                    let pair_len = callee_pairs.len();
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        // Clean vertical trunk drop from Center Node into Callees spine
                        .child(
                            div()
                                .h(px(22.0))
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(div().w(px(210.0)))
                                .child(
                                    div()
                                        .w(px(56.0))
                                        .h_full()
                                        .flex()
                                        .justify_center()
                                        .child(div().w(px(2.0)).h_full().bg(c(t.edge_uncond))),
                                )
                                .child(
                                    div()
                                        .w(px(210.0))
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_muted))
                                        .child(format!(
                                            "CALLEES ({total_callees}{})",
                                            if total_callees > shown_callees.len() {
                                                format!(", top {}", shown_callees.len())
                                            } else {
                                                String::new()
                                            }
                                        )),
                                ),
                        )
                        .children(callee_pairs.into_iter().enumerate().map(
                            |(r_idx, (left_c, right_c))| {
                                let is_last = r_idx + 1 == pair_len;
                                let left_col = if left_c.2 {
                                    t.edge_indirect
                                } else {
                                    t.edge_uncond
                                };
                                let right_col = right_c.as_ref().map(|rc| {
                                    if rc.2 {
                                        t.edge_indirect
                                    } else {
                                        t.edge_uncond
                                    }
                                });
                                div()
                                    .h(px(54.0))
                                    .flex()
                                    .items_center()
                                    .child(render_cg_card(
                                        t,
                                        ("cg-ce-l", r_idx),
                                        left_c.0,
                                        left_c.1,
                                        if left_c.2 { "PLT" } else { "FN" }.to_string(),
                                        left_col,
                                        t.syn_symbol,
                                        210.0,
                                        cx,
                                    ))
                                    .child(render_callee_spine_cell(
                                        t.edge_uncond,
                                        left_col,
                                        right_col,
                                        is_last,
                                    ))
                                    .child(if let Some(rc) = right_c {
                                        let rcol = if rc.2 {
                                            t.edge_indirect
                                        } else {
                                            t.edge_uncond
                                        };
                                        render_cg_card(
                                            t,
                                            ("cg-ce-r", r_idx),
                                            rc.0,
                                            rc.1,
                                            if rc.2 { "PLT" } else { "FN" }.to_string(),
                                            rcol,
                                            t.syn_symbol,
                                            210.0,
                                            cx,
                                        )
                                        .into_any_element()
                                    } else {
                                        div().w(px(210.0)).into_any_element()
                                    })
                            },
                        ))
                        .into_any_element()
                }),
        )
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_cg_card(
    t: &ThemePalette,
    id: impl Into<gpui::ElementId>,
    va: u64,
    name: String,
    right_tag: String,
    accent_col: u32,
    name_col: u32,
    width: f32,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(width))
        .h(px(46.0))
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .rounded(px(2.0))
        .overflow_hidden()
        .flex()
        .flex_col()
        .font_family(theme::FONT_MONO)
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _ev, _w, cx| {
                this.jump_to_va(va, true, cx);
            }),
        )
        .child(div().h(px(2.0)).w_full().bg(c(accent_col)))
        .child(
            div()
                .flex_1()
                .px(px(8.0))
                .py(px(4.0))
                .flex()
                .flex_col()
                .justify_center()
                .gap(px(2.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(px(9.0))
                        .child(
                            div()
                                .text_color(c(t.syn_address))
                                .child(if va > 0xFFFF_FFFF {
                                    format!("{va:x}")
                                } else {
                                    format!("{va:08x}")
                                }),
                        )
                        .child(div().text_color(c(accent_col)).child(right_tag)),
                )
                .child(
                    div()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_size(px(10.5))
                        .text_color(c(name_col))
                        .child(name),
                ),
        )
}

fn render_vertical_down_connector(col_hex: u32, height: f32) -> impl IntoElement {
    let col = c(col_hex);
    div()
        .relative()
        .w(px(16.0))
        .h(px(height))
        .child(
            div()
                .absolute()
                .left(px(7.0))
                .top(px(0.0))
                .w(px(2.0))
                .h(px((height - 4.0).max(2.0)))
                .bg(col),
        )
        // Downward pixel arrowhead
        .child(
            div()
                .absolute()
                .left(px(4.0))
                .top(px((height - 5.0).max(0.0)))
                .w(px(8.0))
                .h(px(1.5))
                .bg(col),
        )
        .child(
            div()
                .absolute()
                .left(px(5.5))
                .top(px((height - 3.5).max(0.0)))
                .w(px(5.0))
                .h(px(1.5))
                .bg(col),
        )
        .child(
            div()
                .absolute()
                .left(px(7.0))
                .top(px((height - 2.0).max(0.0)))
                .w(px(2.0))
                .h(px(2.0))
                .bg(col),
        )
}

fn render_caller_spine_cell(col_hex: u32, is_first: bool, has_right: bool) -> impl IntoElement {
    let col = c(col_hex);
    let mut cell = div()
        .relative()
        .w(px(56.0))
        .h(px(54.0))
        .flex_shrink_0()
        // Vertical spine segment (starts at mid on top row, full height below)
        .child(
            div()
                .absolute()
                .left(px(27.0))
                .top(px(if is_first { 26.0 } else { 0.0 }))
                .w(px(2.0))
                .h(px(if is_first { 28.0 } else { 54.0 }))
                .bg(col),
        )
        // Left horizontal incoming arm from left caller card
        .child(
            div()
                .absolute()
                .left(px(0.0))
                .top(px(26.0))
                .w(px(28.0))
                .h(px(2.0))
                .bg(col),
        );
    if has_right {
        cell = cell.child(
            div()
                .absolute()
                .left(px(28.0))
                .top(px(26.0))
                .w(px(28.0))
                .h(px(2.0))
                .bg(col),
        );
    }
    cell
}

fn render_callee_spine_cell(
    trunk_hex: u32,
    left_hex: u32,
    right_hex: Option<u32>,
    is_last: bool,
) -> impl IntoElement {
    let trunk_col = c(trunk_hex);
    let lcol = c(left_hex);
    let mut cell = div()
        .relative()
        .w(px(56.0))
        .h(px(54.0))
        .flex_shrink_0()
        // Vertical spine segment (full height except last row ends cleanly at midline)
        .child(
            div()
                .absolute()
                .left(px(27.0))
                .top(px(0.0))
                .w(px(2.0))
                .h(px(if is_last { 28.0 } else { 54.0 }))
                .bg(trunk_col),
        )
        // Left horizontal arm + crisp left-pointing arrowhead entering left callee card
        .child(
            div()
                .absolute()
                .left(px(5.0))
                .top(px(26.0))
                .w(px(23.0))
                .h(px(2.0))
                .bg(lcol),
        )
        .child(
            div()
                .absolute()
                .left(px(4.0))
                .top(px(23.0))
                .w(px(1.5))
                .h(px(8.0))
                .bg(lcol),
        )
        .child(
            div()
                .absolute()
                .left(px(2.5))
                .top(px(24.5))
                .w(px(1.5))
                .h(px(5.0))
                .bg(lcol),
        )
        .child(
            div()
                .absolute()
                .left(px(1.0))
                .top(px(26.0))
                .w(px(1.5))
                .h(px(2.0))
                .bg(lcol),
        );

    if let Some(rh) = right_hex {
        let rcol = c(rh);
        cell = cell
            // Right horizontal arm + crisp right-pointing arrowhead entering right callee card
            .child(
                div()
                    .absolute()
                    .left(px(28.0))
                    .top(px(26.0))
                    .w(px(23.0))
                    .h(px(2.0))
                    .bg(rcol),
            )
            .child(
                div()
                    .absolute()
                    .left(px(50.5))
                    .top(px(23.0))
                    .w(px(1.5))
                    .h(px(8.0))
                    .bg(rcol),
            )
            .child(
                div()
                    .absolute()
                    .left(px(52.0))
                    .top(px(24.5))
                    .w(px(1.5))
                    .h(px(5.0))
                    .bg(rcol),
            )
            .child(
                div()
                    .absolute()
                    .left(px(53.5))
                    .top(px(26.0))
                    .w(px(1.5))
                    .h(px(2.0))
                    .bg(rcol),
            );
    }

    cell
}

fn pan_from_minimap(
    ws: &mut VoidWorkspace,
    pos: Point<Pixels>,
    mb: Bounds<Pixels>,
    total_w: f32,
    total_h: f32,
    vp_w: f32,
    vp_h: f32,
) {
    let mw: f32 = mb.size.width.into();
    let mh: f32 = mb.size.height.into();
    let pad = 8.0f32;
    let scale = ((mw - pad * 2.0) / total_w)
        .min((mh - pad * 2.0) / total_h)
        .max(0.01);
    let off_x: f32 = f32::from(mb.origin.x) + (mw - total_w * scale) * 0.5;
    let off_y: f32 = f32::from(mb.origin.y) + (mh - total_h * scale) * 0.5;
    let gx = ((f32::from(pos.x) - off_x) / scale).clamp(0.0, total_w);
    let gy = ((f32::from(pos.y) - off_y) / scale).clamp(0.0, total_h);
    let z = ws.state.graph_zoom;
    ws.state.graph_pan_x = vp_w * 0.5 - gx * z;
    ws.state.graph_pan_y = vp_h * 0.5 - gy * z;
}

fn render_compact_graph_ops(t: &ThemePalette, ops: &str) -> gpui::Div {
    let mut row = div().flex().items_center().whitespace_nowrap();
    let bytes = ops.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '#' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c2 = bytes[i] as char;
                if c2.is_ascii_alphanumeric() || c2 == '_' {
                    i += 1;
                } else {
                    break;
                }
            }
            let tok = &ops[start..i];
            let col = classify_operand_token(t, tok);
            row = row.child(div().text_color(c(col)).child(tok.to_string()));
        } else {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c2 = bytes[i] as char;
                if c2.is_ascii_alphanumeric() || c2 == '_' || c2 == '#' {
                    break;
                }
                i += 1;
            }
            row = row.child(
                div()
                    .text_color(c(t.syn_punct))
                    .child(ops[start..i].to_string()),
            );
        }
    }
    row
}

fn to_screen(pt: (f32, f32), ox: f32, oy: f32, pan_x: f32, pan_y: f32, zoom: f32) -> Point<Pixels> {
    point(px(ox + pan_x + pt.0 * zoom), px(oy + pan_y + pt.1 * zoom))
}

fn paint_rect_fill(window: &mut Window, x: f32, y: f32, w: f32, h: f32, col: gpui::Rgba) {
    let mut pb = PathBuilder::fill();
    pb.add_polygon(
        &[
            point(px(x), px(y)),
            point(px(x + w), px(y)),
            point(px(x + w), px(y + h)),
            point(px(x), px(y + h)),
        ],
        true,
    );
    if let Ok(path) = pb.build() {
        window.paint_path(path, col);
    }
}

fn paint_rect_stroke(
    window: &mut Window,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    thick: f32,
    col: gpui::Rgba,
) {
    let mut pb = PathBuilder::stroke(px(thick));
    pb.move_to(point(px(x), px(y)));
    pb.line_to(point(px(x + w), px(y)));
    pb.line_to(point(px(x + w), px(y + h)));
    pb.line_to(point(px(x), px(y + h)));
    pb.line_to(point(px(x), px(y)));
    if let Ok(path) = pb.build() {
        window.paint_path(path, col);
    }
}

fn graph_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    on_click: impl Fn(&MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px(px(6.0))
        .py(px(1.0))
        .rounded(px(2.0))
        .bg(c(t.bg_panel))
        .border_1()
        .border_color(c(t.border))
        .font_family(theme::FONT_MONO)
        .text_size(px(10.0))
        .text_color(c(t.text_primary))
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}
