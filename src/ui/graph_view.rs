use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use gpui::prelude::*;
use gpui::{
    AnyElement, Bounds, Context, CursorStyle, FontWeight, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, MouseMoveEvent, ParentElement, PathBuilder, Pixels, Point,
    ScrollDelta, ScrollWheelEvent, StatefulInteractiveElement, Styled, Window, canvas, div, point,
    px,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ui::disasm_view::classify_operand_token;
use crate::ui::state::{ActiveModal, GraphLayout, GraphNodeLayout, ViewMode};
use crate::ui::theme::{self, ThemePalette, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::{CfgGraph, EdgeKind, InsnKind};

const MAX_CFG_BLOCKS: usize = 140;
const MAX_SHOWN_INSNS: usize = 28;
const BLOCK_HDR_H: f32 = 22.0;
const BLOCK_ROW_H: f32 = 14.5;
const BLOCK_PAD_Y: f32 = 8.0;
const H_GAP: f32 = 40.0;
const V_GAP: f32 = 54.0;
const CANVAS_PAD: f32 = 44.0;
const MIN_ZOOM: f32 = 0.20;
const MAX_ZOOM: f32 = 2.40;
const LOD_SIMPLIFY_ZOOM: f32 = 0.45;
const MINIMAP_PAD: f32 = 6.0;
const CALLGRAPH_DEFAULT_CAP: usize = 12;
const CALLGRAPH_EXPANDED_CAP: usize = 200;
const PRIMARY_CTA_BLUE: u32 = 0x3A76F0;
const PRIMARY_CTA_BLUE_HOVER: u32 = 0x4C86F7;

#[derive(Debug, Clone)]
struct RoutedEdge {
    from_block: usize,
    to_block: usize,
    kind: EdgeKind,
    points: Vec<(f32, f32)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct GraphBounds {
    min_x: f32,
    min_y: f32,
    max_x: f32,
    max_y: f32,
}

impl GraphBounds {
    fn width(self) -> f32 {
        (self.max_x - self.min_x).max(1.0)
    }

    fn height(self) -> f32 {
        (self.max_y - self.min_y).max(1.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RoutedCacheKey {
    function_va: u64,
    node_count: usize,
    total_w_bits: u32,
    total_h_bits: u32,
    first_va: u64,
    last_va: u64,
    edge_sum: usize,
}

impl RoutedCacheKey {
    fn from_layout(layout: &GraphLayout) -> Self {
        let first_va = layout.nodes.first().map(|n| n.block.start_va).unwrap_or(0);
        let last_va = layout.nodes.last().map(|n| n.block.start_va).unwrap_or(0);
        let edge_sum = layout.nodes.iter().map(|n| n.block.succs.len()).sum();
        Self {
            function_va: layout.function_va,
            node_count: layout.nodes.len(),
            total_w_bits: layout.total_width.to_bits(),
            total_h_bits: layout.total_height.to_bits(),
            first_va,
            last_va,
            edge_sum,
        }
    }
}

struct CachedRoutedGraph {
    edges: Vec<RoutedEdge>,
    bounds: GraphBounds,
}

#[derive(Default)]
struct CallGraphExpandState {
    func_va: u64,
    show_all_callers: bool,
    show_all_callees: bool,
}

thread_local! {
    static ROUTED_CACHE: RefCell<Option<(RoutedCacheKey, Arc<CachedRoutedGraph>)>> =
        const { RefCell::new(None) };
    static LAST_FITTED_FUNC: Cell<Option<u64>> = const { Cell::new(None) };
    static LAST_VP_SIZE: Cell<Option<(f32, f32)>> = const { Cell::new(None) };
    static SHOW_MINIMAP: Cell<bool> = const { Cell::new(true) };
    static CG_EXPAND: RefCell<CallGraphExpandState> = RefCell::new(CallGraphExpandState::default());
}

fn get_or_route_edges(layout: &GraphLayout) -> Arc<CachedRoutedGraph> {
    let key = RoutedCacheKey::from_layout(layout);
    ROUTED_CACHE.with(|slot| {
        if let Some((cached_key, cached_val)) = slot.borrow().as_ref()
            && *cached_key == key
        {
            return Arc::clone(cached_val);
        }
        let edges = route_orthogonal_edges(layout);
        let bounds = compute_graph_bounds(&layout.nodes, &edges);
        let arc = Arc::new(CachedRoutedGraph { edges, bounds });
        *slot.borrow_mut() = Some((key, Arc::clone(&arc)));
        arc
    })
}

fn compute_graph_bounds(nodes: &[GraphNodeLayout], edges: &[RoutedEdge]) -> GraphBounds {
    if nodes.is_empty() {
        return GraphBounds {
            min_x: 0.0,
            min_y: 0.0,
            max_x: 640.0,
            max_y: 420.0,
        };
    }
    let mut min_x = f32::MAX;
    let mut min_y = f32::MAX;
    let mut max_x = f32::MIN;
    let mut max_y = f32::MIN;
    for n in nodes {
        min_x = min_x.min(n.x);
        min_y = min_y.min(n.y);
        max_x = max_x.max(n.x + n.width);
        max_y = max_y.max(n.y + n.height);
    }
    for e in edges {
        for &(px_pt, py_pt) in &e.points {
            min_x = min_x.min(px_pt - 8.0);
            min_y = min_y.min(py_pt - 8.0);
            max_x = max_x.max(px_pt + 8.0);
            max_y = max_y.max(py_pt + 8.0);
        }
    }
    GraphBounds {
        min_x: min_x - 16.0,
        min_y: min_y - 16.0,
        max_x: max_x + 16.0,
        max_y: max_y + 16.0,
    }
}

pub fn compute_graph_layout(cfg: &CfgGraph) -> GraphLayout {
    if cfg.blocks.is_empty() {
        return GraphLayout {
            function_va: cfg.function_va,
            ..Default::default()
        };
    }

    let n = cfg.blocks.len().min(MAX_CFG_BLOCKS);
    let mut id_to_idx: FxHashMap<usize, usize> = FxHashMap::default();
    for (i, b) in cfg.blocks.iter().take(n).enumerate() {
        id_to_idx.insert(b.id, i);
    }

    let entry_idx = cfg
        .blocks
        .iter()
        .take(n)
        .position(|b| b.start_va == cfg.function_va)
        .unwrap_or(0);

    // 1. DFS from entry block to find reachable blocks and classify back-edges
    let mut visited = vec![false; n];
    let mut on_stack = vec![false; n];
    let mut back_edges: FxHashSet<(usize, usize)> = FxHashSet::default();
    let mut forward_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut forward_preds: Vec<Vec<usize>> = vec![Vec::new(); n];

    #[allow(clippy::too_many_arguments)]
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
        entry_idx,
        cfg,
        &id_to_idx,
        &mut visited,
        &mut on_stack,
        &mut back_edges,
        &mut forward_adj,
        &mut forward_preds,
    );

    // 2. Longest-path topological layering on forward DAG (Entry strictly alone at layer 0)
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
    q.push_back(entry_idx);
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

    // Place unreachable/orphan blocks in a bottom overflow layer instead of row 0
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

    for grp in &mut layers {
        grp.sort_by_key(|&i| cfg.blocks[i].start_va);
    }

    // 3. Sugiyama barycenter crossing minimization (6 alternating down/up sweeps)
    for _pass in 0..3 {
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

    // 4. Dynamic block dimensions accounting for resolved symbol names & register prefixes
    let mut block_dims: Vec<(f32, f32)> = Vec::with_capacity(n);
    for b in cfg.blocks.iter().take(n) {
        let hdr_tag = if b.start_va == cfg.function_va {
            "entry"
        } else {
            "loc"
        };
        let mut max_chars = format!("{hdr_tag}_{:x}   B{}", b.start_va, b.id).len();
        for ins in b.insns.iter().take(MAX_SHOWN_INSNS) {
            let va_len = format!("{:x}", ins.va).len();
            let mn_len = ins.mnemonic.len().max(5);
            let op_len = if let Some(tv) = ins.branch_target {
                let sym_len = ins
                    .resolved_target_name
                    .as_deref()
                    .map(|s| s.len().min(42))
                    .unwrap_or_else(|| format!("loc_{tv:x}").len().max(16));
                let prefix_len = strip_branch_prefix(&ins.operands, "", !ins.is_indirect)
                    .map(|p| p.len())
                    .unwrap_or(ins.operands.len() + 1);
                ins.operands.len().max(prefix_len + sym_len)
            } else {
                ins.operands.len()
            };
            let line_chars = va_len + 2 + mn_len + 2 + op_len;
            if line_chars > max_chars {
                max_chars = line_chars;
            }
        }
        let has_more = b.insns.len() > MAX_SHOWN_INSNS;
        let shown_rows = b.insns.len().min(MAX_SHOWN_INSNS).max(1) + usize::from(has_more);
        let bw = ((max_chars as f32) * 7.2 + 36.0).clamp(240.0, 580.0);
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

    // `edges` on GraphLayout is unused by renderers (orthogonal routes are memoized in ROUTED_CACHE)
    // so leave it empty to avoid allocating & cloning unused edge structs.
    let layout = GraphLayout {
        function_va: cfg.function_va,
        nodes,
        edges: Vec::new(),
        total_width,
        total_height: (cur_y + CANVAS_PAD).max(420.0),
    };

    // Pre-populate orthogonal route cache once on layout computation & clear last-fitted guard
    let _ = get_or_route_edges(&layout);
    LAST_FITTED_FUNC.with(|c| {
        if c.get() == Some(cfg.function_va) {
            c.set(None);
        }
    });

    layout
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

/// Push a horizontal exit segment strictly below any taller sibling block overlapping `[x1, x2]`.
fn clear_horiz_below(
    mut y: f32,
    x1: f32,
    x2: f32,
    skip_u: usize,
    skip_v: usize,
    nodes: &[GraphNodeLayout],
    stagger: f32,
) -> f32 {
    let xmin = x1.min(x2);
    let xmax = x1.max(x2);
    for _ in 0..nodes.len().min(32) {
        let mut max_bottom: Option<f32> = None;
        for (i, n) in nodes.iter().enumerate() {
            if i == skip_u || i == skip_v {
                continue;
            }
            if y >= n.y - 5.0
                && y <= n.y + n.height + 5.0
                && xmax > n.x - 6.0
                && xmin < n.x + n.width + 6.0
            {
                let below = n.y + n.height + 10.0 + stagger;
                max_bottom = Some(max_bottom.map_or(below, |m| m.max(below)));
            }
        }
        match max_bottom {
            Some(next_y) if next_y > y => y = next_y,
            _ => break,
        }
    }
    y
}

/// Push a horizontal entry segment strictly above any sibling block overlapping `[x1, x2]`.
fn clear_horiz_above(
    mut y: f32,
    x1: f32,
    x2: f32,
    skip_u: usize,
    skip_v: usize,
    nodes: &[GraphNodeLayout],
    stagger: f32,
) -> f32 {
    let xmin = x1.min(x2);
    let xmax = x1.max(x2);
    for _ in 0..nodes.len().min(32) {
        let mut min_top: Option<f32> = None;
        for (i, n) in nodes.iter().enumerate() {
            if i == skip_u || i == skip_v {
                continue;
            }
            if y >= n.y - 5.0
                && y <= n.y + n.height + 5.0
                && xmax > n.x - 6.0
                && xmin < n.x + n.width + 6.0
            {
                let above = n.y - 12.0 - stagger;
                min_top = Some(min_top.map_or(above, |m| m.min(above)));
            }
        }
        match min_top {
            Some(next_y) if next_y < y => y = next_y,
            _ => break,
        }
    }
    y
}

/// Obstacle-aware orthogonal Manhattan edge router (including outer subway-rail clearance).
fn route_orthogonal_edges(layout: &GraphLayout) -> Vec<RoutedEdge> {
    let nodes = &layout.nodes;
    if nodes.is_empty() {
        return Vec::new();
    }

    let mut id_to_idx: FxHashMap<usize, usize> = FxHashMap::default();
    for (i, n) in nodes.iter().enumerate() {
        id_to_idx.insert(n.block.id, i);
    }

    let mut min_x = f32::MAX;
    let mut max_x = f32::MIN;
    for n in nodes {
        min_x = min_x.min(n.x);
        max_x = max_x.max(n.x + n.width);
    }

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
                        let frac = 0.25
                            + 0.50 * (slot as f32 / (out_cnt.saturating_sub(1).max(1)) as f32);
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
            let side_x = u.x + u.width + 20.0;
            let exit_y = clear_horiz_below(from_y + 14.0, from_x, side_x, e.u, e.v, nodes, 0.0);
            let entry_y = clear_horiz_above(to_y - 16.0, side_x, to_x, e.u, e.v, nodes, 0.0);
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

        // Case 3: Multi-layer forward edge or upward back-edge (loop)
        let out_stagger = ((e.out_slot % 4) as f32) * 5.0;
        let in_stagger = ((in_slot % 4) as f32) * 5.0;
        let base_exit_y = from_y + 14.0 + out_stagger;
        let base_entry_y = to_y - 16.0 - in_stagger;

        let mid_x = (from_x + to_x) * 0.5;
        let mut chosen: Option<(f32, f32, f32)> = None;

        if is_forward {
            let mut candidates: Vec<f32> = Vec::with_capacity(nodes.len() * 2 + 2);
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
                if !vert_hits_node(cand, base_exit_y, base_entry_y, e.u, e.v, nodes)
                    && !horiz_hits_node(base_exit_y, from_x, cand, e.u, e.v, nodes)
                    && !horiz_hits_node(base_entry_y, cand, to_x, e.u, e.v, nodes)
                {
                    chosen = Some((cand, base_exit_y, base_entry_y));
                    break;
                }
            }
        }

        let (rail_x, exit_y, entry_y) = match chosen {
            Some(c_tuple) => c_tuple,
            None => {
                let dist_left = (mid_x - min_x).abs();
                let dist_right = (max_x - mid_x).abs();
                let rx = if dist_left <= dist_right {
                    let rx = min_x - 22.0 - (left_rail_count as f32) * 9.0;
                    left_rail_count += 1;
                    rx
                } else {
                    let rx = max_x + 22.0 + (right_rail_count as f32) * 9.0;
                    right_rail_count += 1;
                    rx
                };
                // Ensure horizontal legs to/from outer subway rail clear taller sibling blocks
                let safe_exit =
                    clear_horiz_below(base_exit_y, from_x, rx, e.u, e.v, nodes, out_stagger);
                let safe_entry =
                    clear_horiz_above(base_entry_y, rx, to_x, e.u, e.v, nodes, in_stagger);
                (rx, safe_exit, safe_entry)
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
        if x >= n.x - 8.0
            && x <= n.x + n.width + 8.0
            && ymax > n.y - 4.0
            && ymin < n.y + n.height + 4.0
        {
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
        if y >= n.y - 4.0
            && y <= n.y + n.height + 4.0
            && xmax > n.x - 6.0
            && xmin < n.x + n.width + 6.0
        {
            return true;
        }
    }
    false
}

pub fn center_graph_pan_x(gl: &GraphLayout, zoom: f32, viewport_w: f32) -> f32 {
    if gl.nodes.is_empty() {
        return (viewport_w - gl.total_width * zoom) * 0.5;
    }
    let routed = get_or_route_edges(gl);
    let mid_x = (routed.bounds.min_x + routed.bounds.max_x) * 0.5;
    viewport_w * 0.5 - mid_x * zoom
}

fn fit_bounds_to_viewport(bounds: GraphBounds, vp_w: f32, vp_h: f32) -> (f32, f32, f32) {
    let gw = (bounds.width() + 32.0).max(200.0);
    let gh = (bounds.height() + 32.0).max(160.0);
    let usable_w = (vp_w - 32.0).max(200.0);
    let usable_h = (vp_h - 32.0).max(160.0);
    let fit = (usable_w / gw).min(usable_h / gh).clamp(MIN_ZOOM, 1.0);
    let mid_x = (bounds.min_x + bounds.max_x) * 0.5;
    let mid_y = (bounds.min_y + bounds.max_y) * 0.5;
    let pan_x = vp_w * 0.5 - mid_x * fit;
    let pan_y = (vp_h * 0.5 - mid_y * fit).max(14.0 - bounds.min_y * fit);
    (fit, pan_x, pan_y)
}

fn zoom_around_point(
    ws: &mut VoidWorkspace,
    new_zoom: f32,
    anchor_x: f32,
    anchor_y: f32,
) {
    let old_zoom = ws.state.graph_zoom.max(0.01);
    let clamped = new_zoom.clamp(MIN_ZOOM, MAX_ZOOM);
    let ratio = clamped / old_zoom;
    ws.state.graph_pan_x = anchor_x - (anchor_x - ws.state.graph_pan_x) * ratio;
    ws.state.graph_pan_y = anchor_y - (anchor_y - ws.state.graph_pan_y) * ratio;
    ws.state.graph_zoom = clamped;
}

pub fn render_graph_view(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    if ws.state.analysis.is_none() {
        return render_empty_state(
            t,
            "No binary loaded",
            "Open an executable or library to inspect Control Flow Graphs.",
            true,
            cx,
        );
    }

    let Some((func_va, node_count)) = ws
        .state
        .graph_layout
        .as_ref()
        .map(|l| (l.function_va, l.nodes.len()))
    else {
        return render_empty_state(
            t,
            "No function selected",
            "Select a function from the sidebar to inspect its Control Flow Graph.",
            false,
            cx,
        );
    };

    let win_w: f32 = window.viewport_size().width.into();
    let win_h: f32 = window.viewport_size().height.into();
    let mut est_used_w = 0.0f32;
    if ws.state.show_sidebar {
        est_used_w += ws.state.sidebar_width;
    }
    if ws.state.show_inspector {
        est_used_w += ws.state.inspector_width;
    }
    let mut est_used_h = 128.0f32;
    if ws.state.show_bottom {
        est_used_h += ws.state.drawer_height;
    }
    let (vp_w, vp_h) = LAST_VP_SIZE.with(|c| {
        c.get().unwrap_or((
            (win_w - est_used_w).max(320.0),
            (win_h - est_used_h).max(200.0),
        ))
    });

    // Borrow layout without cloning instructions; retrieve cached orthogonal routes
    let routed = {
        let layout = match ws.state.graph_layout.as_ref() {
            Some(l) => l,
            None => unreachable!(),
        };
        get_or_route_edges(layout)
    };
    let graph_bounds = routed.bounds;

    // One-shot viewport fit strictly once per newly selected function (never snaps during drag!)
    let needs_auto_fit = LAST_FITTED_FUNC.with(|c| c.get() != Some(func_va))
        && !ws.state.graph_dragging
        && (ws.state.graph_pan_y - 20.0).abs() < 0.05;
    if needs_auto_fit {
        let (fit, px_auto, py_auto) = fit_bounds_to_viewport(graph_bounds, vp_w, vp_h);
        ws.state.graph_zoom = fit;
        ws.state.graph_pan_x = px_auto;
        ws.state.graph_pan_y = py_auto;
        LAST_FITTED_FUNC.with(|c| c.set(Some(func_va)));
    } else if LAST_FITTED_FUNC.with(|c| c.get() != Some(func_va)) {
        LAST_FITTED_FUNC.with(|c| c.set(Some(func_va)));
    }

    let total_blocks = ws
        .state
        .analysis
        .as_ref()
        .and_then(|a| a.cfgs.get(&func_va))
        .map(|c| c.blocks.len())
        .unwrap_or(node_count);
    let truncated_blocks = total_blocks.saturating_sub(node_count);

    let zoom = ws.state.graph_zoom;
    let pan_x = ws.state.graph_pan_x;
    let pan_y = ws.state.graph_pan_y;
    let is_dragging = ws.state.graph_dragging;
    let selected_block = ws.state.graph_selected_block;
    let show_minimap = SHOW_MINIMAP.with(|c| c.get());
    let func_name = ws
        .state
        .resolve_name_at_va(func_va)
        .unwrap_or_else(|| format!("sub_{func_va:x}"));

    let edge_count = routed.edges.len();
    let simplify_lod = zoom < LOD_SIMPLIFY_ZOOM;

    // Shared bounds slots for cursor-centered zoom, toolbar viewport zoom, and minimap drag
    let vp_bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>> = Rc::new(Cell::new(None));
    let vp_bounds_paint = vp_bounds_cell.clone();
    let vp_bounds_wheel = vp_bounds_cell.clone();
    let vp_bounds_zout = vp_bounds_cell.clone();
    let vp_bounds_zin = vp_bounds_cell.clone();
    let vp_bounds_fit = vp_bounds_cell.clone();
    let vp_bounds_reset = vp_bounds_cell.clone();
    let vp_bounds_mini_click = vp_bounds_cell.clone();
    let vp_bounds_mini_drag = vp_bounds_cell.clone();

    let mini_bounds_cell: Rc<Cell<Option<Bounds<Pixels>>>> = Rc::new(Cell::new(None));
    let mini_bounds_paint = mini_bounds_cell.clone();
    let mini_bounds_click = mini_bounds_cell.clone();
    let mini_bounds_drag = mini_bounds_cell.clone();

    // Build basic-block visual nodes AND minimap tuples borrowing `graph_layout` in-place (zero clone!)
    let (mini_nodes, node_elements): (Vec<(usize, bool, f32, f32, f32, f32)>, Vec<AnyElement>) = {
        let Some(layout) = ws.state.graph_layout.as_ref() else {
            return div().into_any_element();
        };
        let has_exact_entry = layout.nodes.iter().any(|n| n.block.start_va == func_va);
        let mut mini = Vec::with_capacity(layout.nodes.len());
        let mut elems = Vec::with_capacity(layout.nodes.len());

        for node in &layout.nodes {
            let b = &node.block;
            let bid = b.id;
            let bva = b.start_va;
            let is_sel = selected_block == Some(bid);
            let is_entry = if has_exact_entry {
                bva == func_va
            } else {
                bid == 0
            };

            mini.push((bid, is_entry, node.x, node.y, node.width, node.height));

            let left = pan_x + node.x * zoom;
            let top = pan_y + node.y * zoom;
            let w = node.width * zoom;
            let h = node.height * zoom;
            let hdr_h = (BLOCK_HDR_H * zoom).max(5.0);

            let block_body = if simplify_lod {
                // Fast semantic LOD skeleton when zoomed below 45% (no tiny unreadable text shaping)
                let shown = b.insns.len().min(MAX_SHOWN_INSNS);
                let step_h = ((h - hdr_h - 4.0) / shown.max(1) as f32).clamp(1.2, 5.0);
                let mut skel = div()
                    .flex_1()
                    .px(px((5.0 * zoom).max(2.0)))
                    .py(px((3.0 * zoom).max(1.0)))
                    .flex()
                    .flex_col()
                    .justify_center()
                    .gap(px((step_h * 0.35).max(0.8)))
                    .overflow_hidden();
                for ins in b.insns.iter().take(12) {
                    let bar_col = match ins.kind {
                        InsnKind::Call
                        | InsnKind::Branch
                        | InsnKind::CondBranch
                        | InsnKind::Return => ca(t.syn_ctrl, 0xB8),
                        InsnKind::DataTransfer => ca(t.syn_load_store, 0x90),
                        InsnKind::Arithmetic => ca(t.syn_arith, 0x90),
                        InsnKind::System => ca(t.status_warn, 0xA8),
                        _ => ca(t.text_muted, 0x66),
                    };
                    let fill_frac =
                        ((ins.mnemonic.len() + ins.operands.len()) as f32 / 34.0).clamp(0.28, 0.94);
                    skel = skel.child(
                        div()
                            .h(px((step_h * 0.55).max(1.5)))
                            .w(gpui::relative(fill_frac))
                            .rounded(px(1.0))
                            .bg(bar_col),
                    );
                }
                skel
            } else {
                let font_sz = (10.5 * zoom).clamp(4.5, 16.0);
                let total_insns = b.insns.len();
                let extra_insns = total_insns.saturating_sub(MAX_SHOWN_INSNS);
                let row_h = BLOCK_ROW_H * zoom;

                let mut body = div()
                    .flex_1()
                    .px(px(6.0 * zoom))
                    .py(px(4.0 * zoom))
                    .flex()
                    .flex_col()
                    .font_family(theme::FONT_MONO)
                    .text_size(px(font_sz))
                    .overflow_hidden();

                for ins in b.insns.iter().take(MAX_SHOWN_INSNS) {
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

                    let ops_elem = if let Some(tv) = ins.branch_target {
                        let resolved = ws
                            .state
                            .resolve_name_at_va(tv)
                            .unwrap_or_else(|| format!("loc_{tv:x}"));
                        if let Some(prefix) =
                            strip_branch_prefix(&ins.operands, &resolved, !ins.is_indirect)
                        {
                            if prefix.is_empty() {
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(c(t.syn_symbol))
                                    .child(resolved)
                            } else {
                                // Preserve conditional branch register operands (e.g. `x0, ` in `cbz x0, loc_...`)
                                div()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(render_compact_graph_ops(t, prefix))
                                    .child(
                                        div()
                                            .text_color(c(t.syn_symbol))
                                            .child(resolved),
                                    )
                            }
                        } else {
                            render_compact_graph_ops(t, &ins.operands)
                        }
                    } else {
                        render_compact_graph_ops(t, &ins.operands)
                    };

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
                                    .child(ins.mnemonic.clone()),
                            )
                            .child(ops_elem),
                    );
                }

                if extra_insns > 0 {
                    body = body.child(
                        div()
                            .h(px(row_h))
                            .flex()
                            .items_center()
                            .text_color(c(t.text_muted))
                            .child(format!("… +{extra_insns} more")),
                    );
                }
                body
            };

            let hdr_elem = if simplify_lod {
                div()
                    .h(px(hdr_h))
                    .w_full()
                    .bg(if is_sel {
                        c(t.accent)
                    } else if is_entry {
                        ca(t.accent, 0xAA)
                    } else {
                        c(t.bg_elevated)
                    })
                    .border_b_1()
                    .border_color(c(t.border_subtle))
            } else {
                let hdr_sz = (10.0 * zoom).clamp(4.5, 15.0);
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
                    .gap(px(4.0))
                    .font_family(theme::FONT_MONO)
                    .text_size(px(hdr_sz))
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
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
                            .flex_shrink_0()
                            .text_color(c(t.text_muted))
                            .child(format!("B{bid}")),
                    )
            };

            elems.push(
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
                    .rounded(px(4.0))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .cursor_pointer()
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
                    .child(hdr_elem)
                    .child(block_body)
                    .into_any_element(),
            );
        }
        (mini, elems)
    };

    let pal_copy = *t;
    let pal_mini = *t;
    let routed_paint = Arc::clone(&routed);
    let zoom_label = format!("{:.0}%", zoom * 100.0);

    div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Standard 26px CFG Header
        .child(
            div()
                .h(px(26.0))
                .flex_shrink_0()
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
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .child("CFG"),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(t.accent))
                                .child(func_name),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(if truncated_blocks > 0 {
                                    c(t.status_warn)
                                } else {
                                    c(t.text_muted)
                                })
                                .child(if truncated_blocks > 0 {
                                    format!("{node_count}/{total_blocks} blocks · {edge_count} edges")
                                } else {
                                    format!(
                                        "{node_count} {} · {edge_count} {}",
                                        if node_count == 1 { "block" } else { "blocks" },
                                        if edge_count == 1 { "edge" } else { "edges" }
                                    )
                                }),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(2.0))
                        .child(pane_ghost_btn(
                            t,
                            "graph-zoom-out",
                            "−",
                            false,
                            true,
                            cx.listener(move |this, _ev, _w, cx| {
                                let (vw, vh) = vp_bounds_zout
                                    .get()
                                    .map(|b| (f32::from(b.size.width), f32::from(b.size.height)))
                                    .unwrap_or((vp_w, vp_h));
                                let next = this.state.graph_zoom - 0.15;
                                zoom_around_point(this, next, vw * 0.5, vh * 0.5);
                                cx.notify();
                            }),
                        ))
                        // Single unified zoom indicator button — clicking resets to 100% centered
                        .child(
                            div()
                                .id("graph-zoom-reset")
                                .h(px(20.0))
                                .min_w(px(42.0))
                                .px(px(6.0))
                                .rounded(px(4.0))
                                .flex()
                                .items_center()
                                .justify_center()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(if (zoom - 1.0).abs() > 0.01 {
                                    c(t.text_primary)
                                } else {
                                    c(t.text_secondary)
                                })
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        let (vw, vh) = vp_bounds_reset
                                            .get()
                                            .map(|b| {
                                                (f32::from(b.size.width), f32::from(b.size.height))
                                            })
                                            .unwrap_or((vp_w, vp_h));
                                        let mid_x = (graph_bounds.min_x + graph_bounds.max_x) * 0.5;
                                        let mid_y = (graph_bounds.min_y + graph_bounds.max_y) * 0.5;
                                        this.state.graph_zoom = 1.0;
                                        this.state.graph_pan_x = vw * 0.5 - mid_x;
                                        this.state.graph_pan_y =
                                            (vh * 0.5 - mid_y).max(16.0 - graph_bounds.min_y);
                                        cx.notify();
                                    }),
                                )
                                .child(zoom_label),
                        )
                        .child(pane_ghost_btn(
                            t,
                            "graph-zoom-in",
                            "+",
                            false,
                            true,
                            cx.listener(move |this, _ev, _w, cx| {
                                let (vw, vh) = vp_bounds_zin
                                    .get()
                                    .map(|b| (f32::from(b.size.width), f32::from(b.size.height)))
                                    .unwrap_or((vp_w, vp_h));
                                let next = this.state.graph_zoom + 0.15;
                                zoom_around_point(this, next, vw * 0.5, vh * 0.5);
                                cx.notify();
                            }),
                        ))
                        .child(div().w(px(1.0)).h(px(12.0)).mx(px(3.0)).bg(c(t.border_subtle)))
                        .child(pane_ghost_btn(
                            t,
                            "graph-fit",
                            "Fit",
                            false,
                            false,
                            cx.listener(move |this, _ev, _w, cx| {
                                let (vw, vh) = vp_bounds_fit
                                    .get()
                                    .map(|b| (f32::from(b.size.width), f32::from(b.size.height)))
                                    .unwrap_or((vp_w, vp_h));
                                let (fit, px_fit, py_fit) =
                                    fit_bounds_to_viewport(graph_bounds, vw, vh);
                                this.state.graph_zoom = fit;
                                this.state.graph_pan_x = px_fit;
                                this.state.graph_pan_y = py_fit;
                                cx.notify();
                            }),
                        ))
                        .child(pane_ghost_btn(
                            t,
                            "graph-toggle-map",
                            "Map",
                            show_minimap,
                            false,
                            cx.listener(|_this, _ev, _w, cx| {
                                SHOW_MINIMAP.with(|c| c.set(!c.get()));
                                cx.notify();
                            }),
                        )),
                ),
        )
        // Truncation notice banner when CFG exceeds MAX_CFG_BLOCKS (140)
        .when(truncated_blocks > 0, |d| {
            d.child(
                div()
                    .h(px(24.0))
                    .flex_shrink_0()
                    .px(px(10.0))
                    .bg(ca(t.status_warn, 0x1A))
                    .border_b_1()
                    .border_color(ca(t.status_warn, 0x66))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .font_family(theme::FONT_UI)
                            .text_size(px(10.5))
                            .text_color(c(t.status_warn))
                            .child(format!(
                                "Graph truncated: displaying {node_count} of {total_blocks} basic blocks ({truncated_blocks} omitted for layout performance)"
                            )),
                    )
                    .child(
                        div()
                            .id("cfg-trunc-open-split")
                            .flex_shrink_0()
                            .px(px(6.0))
                            .py(px(1.0))
                            .rounded(px(4.0))
                            .font_family(theme::FONT_UI)
                            .text_size(px(10.0))
                            .text_color(c(t.text_primary))
                            .cursor_pointer()
                            .hover(|s| s.bg(ca(t.status_warn, 0x30)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.state.view_mode = ViewMode::Split;
                                    cx.notify();
                                }),
                            )
                            .child("Open in Split"),
                    ),
            )
        })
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
                .cursor(if is_dragging {
                    CursorStyle::ClosedHand
                } else {
                    CursorStyle::OpenHand
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, ev: &MouseDownEvent, _w, cx| {
                        this.state.graph_dragging = true;
                        this.state.graph_drag_last =
                            Some((ev.position.x.into(), ev.position.y.into()));
                        cx.notify();
                    }),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _ev, _w, cx| {
                        this.state.graph_dragging = false;
                        this.state.graph_drag_last = None;
                        cx.notify();
                    }),
                )
                .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _w, cx| {
                    if this.state.graph_dragging {
                        if ev.pressed_button != Some(MouseButton::Left) {
                            this.state.graph_dragging = false;
                            this.state.graph_drag_last = None;
                            cx.notify();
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
                        let factor = if dy > 0.0 { 1.12 } else { 0.89 };
                        let next_zoom = this.state.graph_zoom * factor;
                        let (mx, my) = if let Some(b) = vp_bounds_wheel.get() {
                            (
                                f32::from(ev.position.x) - f32::from(b.origin.x),
                                f32::from(ev.position.y) - f32::from(b.origin.y),
                            )
                        } else {
                            (vp_w * 0.5, vp_h * 0.5)
                        };
                        zoom_around_point(this, next_zoom, mx, my);
                        cx.notify();
                    }
                }))
                // Orthogonal Manhattan edge canvas layer (O(1) Arc handle)
                .child(
                    canvas(
                        move |_bounds, _w, _cx| routed_paint,
                        move |bounds, cached, window, _cx| {
                            vp_bounds_paint.set(Some(bounds));
                            let bw_px: f32 = bounds.size.width.into();
                            let bh_px: f32 = bounds.size.height.into();
                            if bw_px > 60.0 && bh_px > 60.0 {
                                LAST_VP_SIZE.with(|c| c.set(Some((bw_px, bh_px))));
                            }
                            let ox: f32 = bounds.origin.x.into();
                            let oy: f32 = bounds.origin.y.into();

                            for pass_selected in [false, true] {
                                for e in &cached.edges {
                                    let is_connected = selected_block.is_some_and(|sb| {
                                        sb == e.from_block || sb == e.to_block
                                    });
                                    if is_connected != pass_selected {
                                        continue;
                                    }
                                    if e.points.len() < 2 {
                                        continue;
                                    }
                                    let Some(&last) = e.points.last() else {
                                        continue;
                                    };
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
                                        ca(base_hex, 0x7A)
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

                                    // Downward filled vector arrowhead at target block top edge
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
                // Syntax-colored basic block nodes (LOD-simplified when zoomed far out)
                .children(node_elements)
                // Compact floating edge-type legend (bottom-left)
                .child(
                    div()
                        .absolute()
                        .left(px(10.0))
                        .bottom(px(10.0))
                        .h(px(20.0))
                        .px(px(8.0))
                        .rounded(px(4.0))
                        .bg(ca(t.bg_surface, 0xE6))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .font_family(theme::FONT_UI)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child(legend_swatch(t.edge_true, "True"))
                        .child(legend_swatch(t.edge_false, "False"))
                        .child(legend_swatch(t.edge_uncond, "Uncond"))
                        .child(legend_swatch(t.edge_indirect, "Indirect")),
                )
                // Toggleable floating Graph Overview Minimap (bottom-right)
                .when(show_minimap, |d| {
                    d.child(
                        div()
                            .id("cfg-minimap")
                            .absolute()
                            .right(px(10.0))
                            .bottom(px(10.0))
                            .w(px(144.0))
                            .h(px(98.0))
                            .bg(c(t.bg_surface))
                            .border_1()
                            .border_color(c(t.border))
                            .rounded(px(4.0))
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, ev: &MouseDownEvent, _w, cx| {
                                    cx.stop_propagation();
                                    if let Some(mb) = mini_bounds_click.get() {
                                        let (vw, vh) = vp_bounds_mini_click
                                            .get()
                                            .map(|b| {
                                                (f32::from(b.size.width), f32::from(b.size.height))
                                            })
                                            .unwrap_or((vp_w, vp_h));
                                        pan_from_minimap(
                                            this,
                                            ev.position,
                                            mb,
                                            graph_bounds,
                                            vw,
                                            vh,
                                        );
                                        cx.notify();
                                    }
                                }),
                            )
                            .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _w, cx| {
                                if ev.pressed_button == Some(MouseButton::Left)
                                    && let Some(mb) = mini_bounds_drag.get()
                                {
                                    cx.stop_propagation();
                                    let (vw, vh) = vp_bounds_mini_drag
                                        .get()
                                        .map(|b| {
                                            (f32::from(b.size.width), f32::from(b.size.height))
                                        })
                                        .unwrap_or((vp_w, vp_h));
                                    pan_from_minimap(this, ev.position, mb, graph_bounds, vw, vh);
                                    cx.notify();
                                }
                            }))
                            .child(
                                div()
                                    .h(px(16.0))
                                    .px(px(6.0))
                                    .bg(c(t.bg_panel))
                                    .border_b_1()
                                    .border_color(c(t.border_subtle))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .font_family(theme::FONT_UI)
                                    .text_size(px(8.5))
                                    .text_color(c(t.text_muted))
                                    .child("Overview")
                                    .child(
                                        div()
                                            .font_family(theme::FONT_MONO)
                                            .child(format!("{:.0}%", zoom * 100.0)),
                                    ),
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
                                                let bw = graph_bounds.width();
                                                let bh = graph_bounds.height();
                                                let scale = ((mw - MINIMAP_PAD * 2.0) / bw)
                                                    .min((mh - MINIMAP_PAD * 2.0) / bh)
                                                    .max(0.005);
                                                let off_x = ox + (mw - bw * scale) * 0.5;
                                                let off_y = oy + (mh - bh * scale) * 0.5;

                                                for (bid, is_entry, nx, ny, nw, nh) in nodes {
                                                    let x0 =
                                                        off_x + (nx - graph_bounds.min_x) * scale;
                                                    let y0 =
                                                        off_y + (ny - graph_bounds.min_y) * scale;
                                                    let rw = (nw * scale).max(3.0);
                                                    let rh = (nh * scale).max(2.0);
                                                    let col = if selected_block == Some(bid) {
                                                        c(pal_mini.accent_warm)
                                                    } else if is_entry {
                                                        c(pal_mini.accent)
                                                    } else {
                                                        c(pal_mini.border_active)
                                                    };
                                                    paint_rect_fill(window, x0, y0, rw, rh, col);
                                                }

                                                let vx0 = (-pan_x / zoom)
                                                    .clamp(graph_bounds.min_x, graph_bounds.max_x);
                                                let vy0 = (-pan_y / zoom)
                                                    .clamp(graph_bounds.min_y, graph_bounds.max_y);
                                                let vx1 = ((-pan_x + vp_w) / zoom)
                                                    .clamp(graph_bounds.min_x, graph_bounds.max_x);
                                                let vy1 = ((-pan_y + vp_h) / zoom)
                                                    .clamp(graph_bounds.min_y, graph_bounds.max_y);
                                                let rx0 =
                                                    off_x + (vx0 - graph_bounds.min_x) * scale;
                                                let ry0 =
                                                    off_y + (vy0 - graph_bounds.min_y) * scale;
                                                let rw = ((vx1 - vx0) * scale).max(8.0);
                                                let rh = ((vy1 - vy0) * scale).max(6.0);
                                                paint_rect_fill(
                                                    window,
                                                    rx0,
                                                    ry0,
                                                    rw,
                                                    rh,
                                                    ca(pal_mini.accent, 0x28),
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
                    )
                }),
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
        return render_empty_state(
            t,
            "No binary loaded",
            "Open an executable or library to inspect function Call Graphs.",
            true,
            cx,
        );
    };

    let Some(fva) = ws
        .state
        .selected_func_va
        .or_else(|| analysis.functions.first().map(|f| f.va))
    else {
        return render_empty_state(
            t,
            "No analyzed functions",
            "This binary does not contain any identified functions.",
            false,
            cx,
        );
    };

    let Some(func) = analysis.function_at(fva) else {
        return render_empty_state(
            t,
            "No function selected",
            "Select a function from the sidebar to inspect its callers and callees.",
            false,
            cx,
        );
    };

    let (expand_callers, expand_callees) = CG_EXPAND.with(|st| {
        let mut s = st.borrow_mut();
        if s.func_va != fva {
            s.func_va = fva;
            s.show_all_callers = false;
            s.show_all_callees = false;
        }
        (s.show_all_callers, s.show_all_callees)
    });
    let caller_cap = if expand_callers {
        CALLGRAPH_EXPANDED_CAP
    } else {
        CALLGRAPH_DEFAULT_CAP
    };
    let callee_cap = if expand_callees {
        CALLGRAPH_EXPANDED_CAP
    } else {
        CALLGRAPH_DEFAULT_CAP
    };

    let center_name = ws.state.display_func_name(func).to_string();
    let center_cc = ws.state.calling_convention_label();
    let center_size = func.size;
    let center_blocks = func.block_count;
    let center_insns = func.insn_count;
    let center_complexity = func.cyclomatic_complexity;

    let mut seen_callers = FxHashSet::default();
    let mut shown_callers: Vec<(u64, String, u64)> = Vec::with_capacity(caller_cap.min(32));
    for &cva in &func.callers {
        if seen_callers.insert(cva) && shown_callers.len() < caller_cap {
            let cname = ws
                .state
                .resolve_name_at_va(cva)
                .unwrap_or_else(|| format!("sub_{cva:X}"));
            let csz = analysis.function_at(cva).map(|f| f.size).unwrap_or(0);
            shown_callers.push((cva, cname, csz));
        }
    }

    let mut seen_callees = FxHashSet::default();
    let mut shown_callees: Vec<(u64, String, bool)> = Vec::with_capacity(callee_cap.min(32));
    for &tva in &func.callees {
        if seen_callees.insert(tva) && shown_callees.len() < callee_cap {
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
    let shown_callers_len = shown_callers.len();
    let shown_callees_len = shown_callees.len();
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
        .min_w_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(t.bg_base))
        // Standard 26px Call Graph Header (long C++ names truncate with ellipsis!)
        .child(
            div()
                .h(px(26.0))
                .flex_shrink_0()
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
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_UI)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(10.5))
                                .text_color(c(t.text_secondary))
                                .child("Call Graph"),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(t.accent))
                                .child(center_name.clone()),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(format!(
                                    "{total_callers} {} · {total_callees} {}",
                                    if total_callers == 1 { "caller" } else { "callers" },
                                    if total_callees == 1 { "callee" } else { "callees" }
                                )),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(3.0))
                        .child(pane_ghost_btn(
                            t,
                            "cg-to-xrefs",
                            "XREFs",
                            false,
                            false,
                            cx.listener(move |this, _ev, win, cx| {
                                this.open_modal(ActiveModal::Xrefs(fva), win, cx);
                            }),
                        ))
                        .child(pane_ghost_btn(
                            t,
                            "cg-to-split",
                            "Split",
                            false,
                            false,
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.view_mode = ViewMode::Split;
                                cx.notify();
                            }),
                        ))
                        .child(pane_ghost_btn(
                            t,
                            "cg-to-cfg",
                            "CFG",
                            false,
                            false,
                            cx.listener(|this, _ev, _w, cx| {
                                this.state.view_mode = ViewMode::Graph;
                                cx.notify();
                            }),
                        )),
                ),
        )
        // Bidirectional scroll wrapper so narrow panes never clip 2-column 476px rows
        .child(
            div()
                .id("callgraph-scroll")
                .flex_1()
                .min_h_0()
                .min_w_0()
                .w_full()
                .overflow_scroll()
                .px(px(16.0))
                .py(px(16.0))
                .child(
                    div()
                        .w_full()
                        .min_w(px(480.0))
                        .flex()
                        .flex_col()
                        .items_center()
                        // Tier 0: Callers header + optional Show all / Open XREFs toggle
                        .child(
                            div()
                                .mb(px(8.0))
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_size(px(10.0))
                                        .text_color(c(t.text_muted))
                                        .child(format!(
                                            "CALLERS ({total_callers}{})",
                                            if total_callers > shown_callers_len {
                                                format!(" · showing {shown_callers_len}")
                                            } else {
                                                String::new()
                                            }
                                        )),
                                )
                                .when(total_callers > CALLGRAPH_DEFAULT_CAP, |d| {
                                    d.child(pane_ghost_btn(
                                        t,
                                        "cg-toggle-callers",
                                        if expand_callers {
                                            "Show top 12"
                                        } else {
                                            "Show all"
                                        },
                                        false,
                                        false,
                                        cx.listener(move |_this, _ev, _w, cx| {
                                            CG_EXPAND.with(|st| {
                                                let mut s = st.borrow_mut();
                                                s.func_va = fva;
                                                s.show_all_callers = !s.show_all_callers;
                                            });
                                            cx.notify();
                                        }),
                                    ))
                                })
                                .when(total_callers > CALLGRAPH_EXPANDED_CAP && expand_callers, |d| {
                                    d.child(pane_ghost_btn(
                                        t,
                                        "cg-callers-xrefs",
                                        "Open XREFs",
                                        false,
                                        false,
                                        cx.listener(move |this, _ev, win, cx| {
                                            this.open_modal(ActiveModal::Xrefs(fva), win, cx);
                                        }),
                                    ))
                                }),
                        )
                        .child(if !has_callers {
                            div()
                                .px(px(12.0))
                                .py(px(6.0))
                                .mb(px(12.0))
                                .bg(c(t.bg_panel))
                                .border_1()
                                .border_color(c(t.border_subtle))
                                .rounded(px(4.0))
                                .font_family(theme::FONT_UI)
                                .text_size(px(10.5))
                                .text_color(c(t.text_muted))
                                .child("No direct callers (entry, export, or indirect)")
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
                                    format!("{csz} B"),
                                    t.edge_true,
                                    t.text_primary,
                                    240.0,
                                    cx,
                                ))
                                .child(render_vertical_down_connector(t.edge_true, 24.0))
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
                                                format!("{} B", left_c.2),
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
                                                    format!("{} B", rc.2),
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
                                    if pair_len > 0 { 22.0 } else { 0.0 },
                                ))
                                .into_any_element()
                        })
                        // Tier 1: Clickable Active Function (Center Node)
                        .child(
                            div()
                                .id("cg-center-node")
                                .w(px(344.0))
                                .bg(c(t.bg_elevated))
                                .border_1()
                                .border_color(c(t.accent))
                                .rounded(px(4.0))
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .font_family(theme::FONT_MONO)
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, ev: &MouseDownEvent, _w, cx| {
                                        if ev.click_count >= 2 {
                                            this.state.view_mode = ViewMode::Graph;
                                        } else {
                                            this.state.view_mode = ViewMode::Split;
                                        }
                                        this.select_disasm_va(fva, cx);
                                    }),
                                )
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
                                                .child(format_va_upper(fva)),
                                        )
                                        .child(
                                            div()
                                                .font_family(theme::FONT_UI)
                                                .text_size(px(9.5))
                                                .text_color(c(t.text_secondary))
                                                .child(center_cc),
                                        ),
                                )
                                .child(
                                    div()
                                        .px(px(10.0))
                                        .py(px(8.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.0))
                                        .child(
                                            div()
                                                .overflow_hidden()
                                                .text_ellipsis()
                                                .whitespace_nowrap()
                                                .text_size(px(12.0))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(c(t.text_primary))
                                                .child(center_name),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(8.0))
                                                .text_size(px(9.5))
                                                .text_color(c(t.text_muted))
                                                .child(format!(
                                                    "{center_size} B · {center_insns} insns · {center_blocks} blk · CC {center_complexity}"
                                                ))
                                                .child(
                                                    div()
                                                        .font_family(theme::FONT_UI)
                                                        .text_size(px(9.0))
                                                        .text_color(c(t.accent))
                                                        .child("Open →"),
                                                ),
                                        ),
                                ),
                        )
                        // Tier 2: Callees (label cleanly centered on central spine!)
                        .child(if !has_callees {
                            div()
                                .mt(px(14.0))
                                .flex()
                                .flex_col()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_size(px(10.0))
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
                                        .rounded(px(4.0))
                                        .font_family(theme::FONT_UI)
                                        .text_size(px(10.5))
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
                                .child(div().w(px(1.8)).h(px(10.0)).bg(c(accent_col)))
                                .child(
                                    div()
                                        .px(px(8.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(c(t.bg_surface))
                                        .border_1()
                                        .border_color(c(t.border_subtle))
                                        .font_family(theme::FONT_UI)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_muted))
                                        .child("CALLEES (1)"),
                                )
                                .child(render_vertical_down_connector(accent_col, 18.0))
                                .child(render_cg_card(
                                    t,
                                    "cg-callee-0",
                                    tva,
                                    tname,
                                    if is_imp { "PLT" } else { "FN" }.to_string(),
                                    accent_col,
                                    t.syn_symbol,
                                    240.0,
                                    cx,
                                ))
                                .into_any_element()
                        } else {
                            let pair_len = callee_pairs.len();
                            div()
                                .flex()
                                .flex_col()
                                .items_center()
                                // Centered vertical trunk + centered CALLEES pill badge directly on the spine
                                .child(div().w(px(1.8)).h(px(10.0)).bg(c(t.edge_uncond)))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .px(px(8.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(c(t.bg_surface))
                                                .border_1()
                                                .border_color(c(t.border_subtle))
                                                .font_family(theme::FONT_UI)
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_size(px(9.5))
                                                .text_color(c(t.text_muted))
                                                .child(format!(
                                                    "CALLEES ({total_callees}{})",
                                                    if total_callees > shown_callees_len {
                                                        format!(" · showing {shown_callees_len}")
                                                    } else {
                                                        String::new()
                                                    }
                                                )),
                                        )
                                        .when(total_callees > CALLGRAPH_DEFAULT_CAP, |d| {
                                            d.child(pane_ghost_btn(
                                                t,
                                                "cg-toggle-callees",
                                                if expand_callees {
                                                    "Show top 12"
                                                } else {
                                                    "Show all"
                                                },
                                                false,
                                                false,
                                                cx.listener(move |_this, _ev, _w, cx| {
                                                    CG_EXPAND.with(|st| {
                                                        let mut s = st.borrow_mut();
                                                        s.func_va = fva;
                                                        s.show_all_callees = !s.show_all_callees;
                                                    });
                                                    cx.notify();
                                                }),
                                            ))
                                        }),
                                )
                                .child(div().w(px(1.8)).h(px(10.0)).bg(c(t.edge_uncond)))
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
                ),
        )
        .into_any_element()
}

fn format_va_upper(va: u64) -> String {
    if va > 0xFFFF_FFFF {
        format!("0x{va:X}")
    } else {
        format!("0x{va:08X}")
    }
}

fn legend_swatch(col_hex: u32, label: &'static str) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap(px(4.0))
        .child(div().w(px(8.0)).h(px(2.0)).rounded(px(1.0)).bg(c(col_hex)))
        .child(label)
}

fn render_empty_state(
    t: &ThemePalette,
    title: &'static str,
    subtitle: &'static str,
    show_open_btn: bool,
    cx: &mut Context<VoidWorkspace>,
) -> AnyElement {
    div()
        .flex_1()
        .h_full()
        .w_full()
        .bg(c(t.bg_base))
        .flex()
        .items_center()
        .justify_center()
        .p(px(24.0))
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(13.0))
                        .text_color(c(t.text_primary))
                        .child(title),
                )
                .child(
                    div()
                        .font_family(theme::FONT_UI)
                        .text_size(px(11.5))
                        .text_color(c(t.text_muted))
                        .child(subtitle),
                )
                .when(show_open_btn, |d| {
                    d.child(
                        div()
                            .id("graph-empty-open")
                            .mt(px(4.0))
                            .h(px(28.0))
                            .px(px(14.0))
                            .rounded(px(4.0))
                            .bg(c(PRIMARY_CTA_BLUE))
                            .flex()
                            .items_center()
                            .font_family(theme::FONT_UI)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(11.0))
                            .text_color(c(0xFFFFFF))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(PRIMARY_CTA_BLUE_HOVER)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| {
                                    this.open_binary_dialog(cx);
                                }),
                            )
                            .child("Open Binary"),
                    )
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
        .rounded(px(4.0))
        .overflow_hidden()
        .flex()
        .flex_col()
        .font_family(theme::FONT_MONO)
        .cursor_pointer()
        .hover(|s| s.bg(c(t.bg_hover)).border_color(c(accent_col)))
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
                        .gap(px(6.0))
                        .text_size(px(9.0))
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.syn_address))
                                .child(format_va_upper(va)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(c(accent_col))
                                .child(right_tag),
                        ),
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

/// Crisp HiDPI vector downward connector with filled triangular arrowhead.
fn render_vertical_down_connector(col_hex: u32, height: f32) -> impl IntoElement {
    let col = c(col_hex);
    canvas(
        |_bounds, _w, _cx| (),
        move |bounds, _st, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            if h <= 1.0 {
                return;
            }
            let cx_p = x0 + w * 0.5;
            let ah = 6.5f32.min(h * 0.5);
            let aw = 4.5f32;

            let mut stem = PathBuilder::stroke(px(1.8));
            stem.move_to(point(px(cx_p), px(y0)));
            stem.line_to(point(px(cx_p), px(y0 + h - ah + 1.0)));
            if let Ok(path) = stem.build() {
                window.paint_path(path, col);
            }

            let mut arrow = PathBuilder::fill();
            arrow.add_polygon(
                &[
                    point(px(cx_p), px(y0 + h)),
                    point(px(cx_p - aw), px(y0 + h - ah)),
                    point(px(cx_p + aw), px(y0 + h - ah)),
                ],
                true,
            );
            if let Ok(path) = arrow.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(16.0))
    .h(px(height))
    .flex_shrink_0()
}

/// Crisp HiDPI vector spine joining left/right caller cards into the central downward trunk.
fn render_caller_spine_cell(col_hex: u32, is_first: bool, has_right: bool) -> impl IntoElement {
    let col = c(col_hex);
    canvas(
        |_bounds, _w, _cx| (),
        move |bounds, _st, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let mid_x = x0 + w * 0.5;
            let mid_y = y0 + h * 0.5;

            let mut pb = PathBuilder::stroke(px(1.8));
            pb.move_to(point(px(mid_x), px(if is_first { mid_y } else { y0 })));
            pb.line_to(point(px(mid_x), px(y0 + h)));
            pb.move_to(point(px(x0), px(mid_y)));
            pb.line_to(point(px(mid_x), px(mid_y)));
            if has_right {
                pb.move_to(point(px(mid_x), px(mid_y)));
                pb.line_to(point(px(x0 + w), px(mid_y)));
            }
            if let Ok(path) = pb.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(56.0))
    .h(px(54.0))
    .flex_shrink_0()
}

/// Crisp HiDPI vector spine branching out to left/right callee cards with filled triangular arrowheads.
fn render_callee_spine_cell(
    trunk_hex: u32,
    left_hex: u32,
    right_hex: Option<u32>,
    is_last: bool,
) -> impl IntoElement {
    let trunk_col = c(trunk_hex);
    let lcol = c(left_hex);
    let rcol = right_hex.map(c);
    canvas(
        |_bounds, _w, _cx| (),
        move |bounds, _st, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let mid_x = x0 + w * 0.5;
            let mid_y = y0 + h * 0.5;
            let ah = 6.0f32;
            let aw = 4.2f32;

            // Vertical central trunk
            let mut trunk = PathBuilder::stroke(px(1.8));
            trunk.move_to(point(px(mid_x), px(y0)));
            trunk.line_to(point(px(mid_x), px(if is_last { mid_y + 0.8 } else { y0 + h })));
            if let Ok(path) = trunk.build() {
                window.paint_path(path, trunk_col);
            }

            // Left branch + vector triangle pointing left into left callee card
            let mut larm = PathBuilder::stroke(px(1.8));
            larm.move_to(point(px(mid_x), px(mid_y)));
            larm.line_to(point(px(x0 + ah - 1.0), px(mid_y)));
            if let Ok(path) = larm.build() {
                window.paint_path(path, lcol);
            }
            let mut ltri = PathBuilder::fill();
            ltri.add_polygon(
                &[
                    point(px(x0), px(mid_y)),
                    point(px(x0 + ah), px(mid_y - aw)),
                    point(px(x0 + ah), px(mid_y + aw)),
                ],
                true,
            );
            if let Ok(path) = ltri.build() {
                window.paint_path(path, lcol);
            }

            // Optional right branch + vector triangle pointing right into right callee card
            if let Some(rc) = rcol {
                let rx_end = x0 + w;
                let mut rarm = PathBuilder::stroke(px(1.8));
                rarm.move_to(point(px(mid_x), px(mid_y)));
                rarm.line_to(point(px(rx_end - ah + 1.0), px(mid_y)));
                if let Ok(path) = rarm.build() {
                    window.paint_path(path, rc);
                }
                let mut rtri = PathBuilder::fill();
                rtri.add_polygon(
                    &[
                        point(px(rx_end), px(mid_y)),
                        point(px(rx_end - ah), px(mid_y - aw)),
                        point(px(rx_end - ah), px(mid_y + aw)),
                    ],
                    true,
                );
                if let Ok(path) = rtri.build() {
                    window.paint_path(path, rc);
                }
            }
        },
    )
    .w(px(56.0))
    .h(px(54.0))
    .flex_shrink_0()
}

fn pan_from_minimap(
    ws: &mut VoidWorkspace,
    pos: Point<Pixels>,
    mb: Bounds<Pixels>,
    gb: GraphBounds,
    vp_w: f32,
    vp_h: f32,
) {
    let mw: f32 = mb.size.width.into();
    let mh: f32 = mb.size.height.into();
    let bw = gb.width();
    let bh = gb.height();
    let scale = ((mw - MINIMAP_PAD * 2.0) / bw)
        .min((mh - MINIMAP_PAD * 2.0) / bh)
        .max(0.005);
    let off_x: f32 = f32::from(mb.origin.x) + (mw - bw * scale) * 0.5;
    let off_y: f32 = f32::from(mb.origin.y) + (mh - bh * scale) * 0.5;
    let gx = (gb.min_x + (f32::from(pos.x) - off_x) / scale).clamp(gb.min_x, gb.max_x);
    let gy = (gb.min_y + (f32::from(pos.y) - off_y) / scale).clamp(gb.min_y, gb.max_y);
    let z = ws.state.graph_zoom;
    ws.state.graph_pan_x = vp_w * 0.5 - gx * z;
    ws.state.graph_pan_y = vp_h * 0.5 - gy * z;
}

/// If `ops` ends with a raw branch address or direct symbol target, return the prefix
/// before that target (e.g. `"x0, "` for `cbz x0, 0x1040`, `"w8, #3, "` for `tbnz w8, #3, loc_...`).
fn strip_branch_prefix<'a>(ops: &'a str, resolved_lbl: &str, is_direct: bool) -> Option<&'a str> {
    if ops.is_empty() {
        return Some("");
    }
    if let Some(comma) = ops.rfind(',') {
        let after = &ops[comma + 1..];
        let tail = after.trim();
        if looks_like_raw_target(tail)
            || (!resolved_lbl.is_empty() && tail == resolved_lbl)
            || (is_direct && looks_like_sym_target(tail))
        {
            let leading_ws = after.len() - after.trim_start().len();
            return Some(&ops[..comma + 1 + leading_ws]);
        }
        None
    } else if looks_like_raw_target(ops)
        || (!resolved_lbl.is_empty() && ops == resolved_lbl)
        || (is_direct && looks_like_sym_target(ops))
    {
        Some("")
    } else {
        None
    }
}

fn looks_like_raw_target(tok: &str) -> bool {
    let mut s = tok.trim();
    for prefix in ["short ", "near ptr ", "near ", "far ptr ", "far "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }
    if s.starts_with("$+") || s.starts_with("$-") || s.starts_with("#0x") || s.starts_with("0x") {
        return true;
    }
    if s.starts_with("loc_") || s.starts_with("sub_") {
        return true;
    }
    let stripped = s.trim_end_matches('h');
    !stripped.is_empty() && stripped.chars().all(|c| c.is_ascii_hexdigit())
}

fn looks_like_sym_target(tok: &str) -> bool {
    let s = tok.trim();
    if s.is_empty() || s.contains('[') || s.contains(' ') {
        return false;
    }
    !is_known_register(&s.to_ascii_lowercase())
}

fn is_known_register(s: &str) -> bool {
    matches!(
        s,
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "rip"
            | "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip"
            | "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp"
            | "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh"
            | "sil" | "dil" | "bpl" | "spl"
            | "lr" | "pc" | "fp" | "ip" | "xzr" | "wzr" | "wsp"
    ) || {
        let b = s.as_bytes();
        if b.len() >= 2 && matches!(b[0], b'x' | b'w') {
            s[1..].parse::<u8>().is_ok_and(|n| n <= 30)
        } else if b.len() >= 2 && matches!(b[0], b'v' | b'd' | b's' | b'q' | b'h' | b'b') {
            s[1..].parse::<u8>().is_ok_and(|n| n <= 31)
        } else if let Some(rest) = s.strip_prefix('r') {
            let digits = rest.trim_end_matches(['d', 'w', 'b']);
            digits.parse::<u8>().is_ok_and(|n| n <= 15)
        } else {
            false
        }
    }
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

fn to_screen(
    pt: (f32, f32),
    ox: f32,
    oy: f32,
    pan_x: f32,
    pan_y: f32,
    zoom: f32,
) -> Point<Pixels> {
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

fn pane_ghost_btn(
    t: &ThemePalette,
    id: &'static str,
    label: &'static str,
    active: bool,
    mono: bool,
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
        .font_family(if mono { theme::FONT_MONO } else { theme::FONT_UI })
        .font_weight(FontWeight::MEDIUM)
        .text_size(px(10.0))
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
