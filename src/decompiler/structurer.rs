use crate::decompiler::ir::{IrExpr, IrStmt, LiftedBlock, LiftedFunction};
use crate::decompiler::opt::invert_cond;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone)]
pub enum StmtNode {
    Seq(Vec<StmtNode>),
    BlockStmts {
        block_id: usize,
        stmts: Vec<IrStmt>,
    },
    If {
        cond: IrExpr,
        cond_vas: Vec<u64>,
        then_branch: Box<StmtNode>,
        else_branch: Option<Box<StmtNode>>,
    },
    While {
        cond: IrExpr,
        cond_vas: Vec<u64>,
        body: Box<StmtNode>,
    },
    DoWhile {
        body: Box<StmtNode>,
        cond: IrExpr,
        cond_vas: Vec<u64>,
    },
    For {
        init: Box<IrStmt>,
        cond: IrExpr,
        cond_vas: Vec<u64>,
        step: Box<IrStmt>,
        body: Box<StmtNode>,
    },
    Switch {
        expr: IrExpr,
        cond_vas: Vec<u64>,
        cases: Vec<(Vec<i64>, StmtNode)>,
        default_branch: Option<Box<StmtNode>>,
    },
    Break(Option<u64>),
    Continue(Option<u64>),
    Label(usize),
    Goto(usize, Option<u64>),
}

#[derive(Debug, Clone)]
struct LoopInfo {
    body: FxHashSet<usize>,
    latches: Vec<usize>,
    exits: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
struct ActiveLoop {
    header: usize,
    exit: Option<usize>,
}

pub fn structure_cfg(func: &LiftedFunction) -> StmtNode {
    let n = func.blocks.len();
    if n == 0 {
        return StmtNode::Seq(Vec::new());
    }
    if n == 1 {
        return StmtNode::BlockStmts {
            block_id: 0,
            stmts: strip_trailing_jumps(&func.blocks[0].stmts),
        };
    }

    let (rpo, rpo_idx) = compute_rpo(&func.blocks);
    let idom = compute_dominators(&func.blocks, &rpo, &rpo_idx);
    let ipdom = compute_post_dominators(&func.blocks);
    let loops = find_natural_loops(&func.blocks, &idom);

    let mut emitted = FxHashSet::default();
    let mut referenced_labels = FxHashSet::default();
    let mut structurer = Structurer {
        blocks: &func.blocks,
        ipdom: &ipdom,
        loops: &loops,
        emitted: &mut emitted,
        referenced_labels: &mut referenced_labels,
    };

    let raw = structurer.emit_region(0, None, None, 0);

    // Emit any remaining unreachable blocks cleanly at the end if they carry statements
    let mut all_nodes = vec![raw];
    for blk in &func.blocks {
        if !emitted.contains(&blk.id) {
            let clean = strip_trailing_jumps(&blk.stmts);
            if !clean.is_empty() || referenced_labels.contains(&blk.id) {
                emitted.insert(blk.id);
                all_nodes.push(StmtNode::Label(blk.id));
                if !clean.is_empty() {
                    all_nodes.push(StmtNode::BlockStmts {
                        block_id: blk.id,
                        stmts: clean,
                    });
                }
            }
        }
    }

    let combined = if all_nodes.len() == 1 {
        all_nodes
            .into_iter()
            .next()
            .unwrap_or_else(|| StmtNode::Seq(Vec::new()))
    } else {
        StmtNode::Seq(all_nodes)
    };

    let pruned = prune_unused_labels(combined, &referenced_labels, 0);
    refine_ast(pruned, 0)
}

fn strip_trailing_jumps(stmts: &[IrStmt]) -> Vec<IrStmt> {
    stmts
        .iter()
        .filter(|s| !matches!(s, IrStmt::Jump { .. } | IrStmt::CondJump { .. }))
        .cloned()
        .collect()
}

fn compute_rpo(blocks: &[LiftedBlock]) -> (Vec<usize>, FxHashMap<usize, usize>) {
    if blocks.is_empty() {
        return (Vec::new(), FxHashMap::default());
    }
    let mut visited = FxHashSet::default();
    let mut postorder = Vec::with_capacity(blocks.len());
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    visited.insert(0);

    while let Some((b, next_idx)) = stack.last_mut() {
        let cur = *b;
        let succ_len = blocks.get(cur).map(|blk| blk.succs.len()).unwrap_or(0);
        if *next_idx < succ_len {
            let succ = blocks[cur].succs[*next_idx].0;
            *next_idx += 1;
            if succ < blocks.len() && visited.insert(succ) {
                stack.push((succ, 0));
            }
        } else {
            postorder.push(cur);
            stack.pop();
        }
    }

    postorder.reverse();
    let mut rpo_idx = FxHashMap::default();
    for (pos, &id) in postorder.iter().enumerate() {
        rpo_idx.insert(id, pos);
    }
    (postorder, rpo_idx)
}

fn compute_dominators(
    blocks: &[LiftedBlock],
    rpo: &[usize],
    rpo_idx: &FxHashMap<usize, usize>,
) -> FxHashMap<usize, usize> {
    let mut idom = FxHashMap::default();
    if rpo.is_empty() {
        return idom;
    }
    idom.insert(0usize, 0usize);

    let mut changed = true;
    let mut iter_guard = 0usize;
    while changed && iter_guard < 64 {
        changed = false;
        iter_guard += 1;
        for &b in rpo {
            if b == 0 {
                continue;
            }
            let Some(b_blk) = blocks.get(b) else {
                continue;
            };
            let mut new_idom = None;
            for &p in &b_blk.preds {
                if idom.contains_key(&p) {
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom, rpo_idx),
                    });
                }
            }
            if let Some(ni) = new_idom {
                if idom.get(&b).copied() != Some(ni) {
                    idom.insert(b, ni);
                    changed = true;
                }
            }
        }
    }
    idom
}

/// Exact immediate post-dominator tree via Cooper-Harvey-Kennedy on the reversed CFG.
fn compute_post_dominators(blocks: &[LiftedBlock]) -> FxHashMap<usize, usize> {
    let n = blocks.len();
    let exit_id = n;
    let mut rev_succs: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    let mut rev_preds: Vec<Vec<usize>> = vec![Vec::new(); n + 1];

    for blk in blocks {
        if blk.succs.is_empty() {
            rev_succs[exit_id].push(blk.id);
            rev_preds[blk.id].push(exit_id);
        } else {
            for &(s, _) in &blk.succs {
                if s < n {
                    rev_succs[s].push(blk.id);
                    rev_preds[blk.id].push(s);
                }
            }
        }
    }

    // Reverse-CFG RPO from virtual exit_id
    let mut visited = FxHashSet::default();
    let mut postorder = Vec::with_capacity(n + 1);
    let mut stack: Vec<(usize, usize)> = vec![(exit_id, 0)];
    visited.insert(exit_id);

    while let Some((node, idx)) = stack.last_mut() {
        let cur = *node;
        if *idx < rev_succs[cur].len() {
            let nxt = rev_succs[cur][*idx];
            *idx += 1;
            if visited.insert(nxt) {
                stack.push((nxt, 0));
            }
        } else {
            postorder.push(cur);
            stack.pop();
        }
    }
    postorder.reverse();
    let mut rpo_idx = FxHashMap::default();
    for (pos, &id) in postorder.iter().enumerate() {
        rpo_idx.insert(id, pos);
    }

    let mut ipdom = FxHashMap::default();
    ipdom.insert(exit_id, exit_id);

    let mut changed = true;
    let mut iter_guard = 0usize;
    while changed && iter_guard < 64 {
        changed = false;
        iter_guard += 1;
        for &b in &postorder {
            if b == exit_id {
                continue;
            }
            let mut new_ipdom = None;
            for &s in &rev_preds[b] {
                if ipdom.contains_key(&s) {
                    new_ipdom = Some(match new_ipdom {
                        None => s,
                        Some(cur) => intersect(s, cur, &ipdom, &rpo_idx),
                    });
                }
            }
            if let Some(ni) = new_ipdom {
                if ipdom.get(&b).copied() != Some(ni) {
                    ipdom.insert(b, ni);
                    changed = true;
                }
            }
        }
    }

    // Strip virtual exit_id from returned map so callers get Option<real_block_id>
    ipdom.retain(|&k, &mut v| k != exit_id && v != exit_id);
    ipdom
}

fn intersect(
    mut b1: usize,
    mut b2: usize,
    idom: &FxHashMap<usize, usize>,
    rpo_idx: &FxHashMap<usize, usize>,
) -> usize {
    let mut guard = 0usize;
    while b1 != b2 && guard < 4096 {
        guard += 1;
        let i1 = rpo_idx.get(&b1).copied().unwrap_or(usize::MAX);
        let i2 = rpo_idx.get(&b2).copied().unwrap_or(usize::MAX);
        if i1 > i2 {
            b1 = idom.get(&b1).copied().unwrap_or(0);
        } else {
            b2 = idom.get(&b2).copied().unwrap_or(0);
        }
    }
    b1
}

fn dominates(idom: &FxHashMap<usize, usize>, a: usize, mut b: usize) -> bool {
    let mut guard = 0usize;
    while guard < 4096 {
        if a == b {
            return true;
        }
        if b == 0 {
            return false;
        }
        match idom.get(&b).copied() {
            Some(parent) if parent != b => b = parent,
            _ => return false,
        }
        guard += 1;
    }
    false
}

fn find_natural_loops(
    blocks: &[LiftedBlock],
    idom: &FxHashMap<usize, usize>,
) -> FxHashMap<usize, LoopInfo> {
    let mut loops: FxHashMap<usize, LoopInfo> = FxHashMap::default();
    for blk in blocks {
        for &(succ, _) in &blk.succs {
            if dominates(idom, succ, blk.id) {
                let info = loops.entry(succ).or_insert_with(|| LoopInfo {
                    body: FxHashSet::default(),
                    latches: Vec::new(),
                    exits: Vec::new(),
                });
                info.body.insert(succ);
                if !info.latches.contains(&blk.id) {
                    info.latches.push(blk.id);
                }
                let mut stack = vec![blk.id];
                while let Some(cur) = stack.pop() {
                    if info.body.insert(cur) {
                        if let Some(cblk) = blocks.get(cur) {
                            for &p in &cblk.preds {
                                if !info.body.contains(&p) {
                                    stack.push(p);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Compute exit targets for each loop
    for info in loops.values_mut() {
        let mut exits = Vec::new();
        for &b in &info.body {
            if let Some(blk) = blocks.get(b) {
                for &(s, _) in &blk.succs {
                    if !info.body.contains(&s) && !exits.contains(&s) {
                        exits.push(s);
                    }
                }
            }
        }
        info.exits = exits;
    }

    loops
}

struct Structurer<'a> {
    blocks: &'a [LiftedBlock],
    ipdom: &'a FxHashMap<usize, usize>,
    loops: &'a FxHashMap<usize, LoopInfo>,
    emitted: &'a mut FxHashSet<usize>,
    referenced_labels: &'a mut FxHashSet<usize>,
}

impl<'a> Structurer<'a> {
    /// Iterative sequential region emitter (never overflows stack on long linear chains!).
    fn emit_region(
        &mut self,
        start_block: usize,
        stop_at: Option<usize>,
        active_loop: Option<ActiveLoop>,
        depth: usize,
    ) -> StmtNode {
        let mut seq = Vec::new();
        let mut cur_opt = Some(start_block);

        while let Some(block_id) = cur_opt {
            cur_opt = None;

            if Some(block_id) == stop_at {
                break;
            }
            if let Some(al) = active_loop {
                if Some(block_id) == al.exit {
                    seq.push(StmtNode::Break(None));
                    break;
                }
                if block_id == al.header && self.emitted.contains(&block_id) {
                    seq.push(StmtNode::Continue(None));
                    break;
                }
            }
            if depth >= 64 || block_id >= self.blocks.len() {
                if block_id < self.blocks.len() {
                    self.referenced_labels.insert(block_id);
                    seq.push(StmtNode::Goto(block_id, None));
                }
                break;
            }
            if !self.emitted.insert(block_id) {
                // Inline tiny 1-2 statement pure leaf blocks that flow straight to `stop_at`
                // instead of emitting awkward `goto LABEL_N` jumping into an earlier `if` arm!
                if let Some(target_blk) = self.blocks.get(block_id) {
                    let clean = strip_trailing_jumps(&target_blk.stmts);
                    let goes_to_stop = target_blk.branch_cond.is_none()
                        && target_blk.switch_cases.is_empty()
                        && (target_blk.uncond_target == stop_at
                            || (target_blk.succs.is_empty() && !clean.is_empty()));
                    if goes_to_stop && clean.len() <= 2 && !clean.is_empty() {
                        seq.push(StmtNode::BlockStmts {
                            block_id,
                            stmts: clean,
                        });
                        break;
                    }
                }
                self.referenced_labels.insert(block_id);
                seq.push(StmtNode::Goto(block_id, None));
                break;
            }

            let blk = &self.blocks[block_id];
            let clean_stmts = strip_trailing_jumps(&blk.stmts);

            // 1. Check natural loop header (pre-tested `while` or post-tested `do-while`)
            if let Some(loop_info) = self.loops.get(&block_id) {
                // Case A: Pre-tested loop header (header conditionally exits the loop)
                if let (Some(cond), Some(t_id), Some(f_id)) =
                    (&blk.branch_cond, blk.true_target, blk.false_target)
                {
                    let t_in = loop_info.body.contains(&t_id);
                    let f_in = loop_info.body.contains(&f_id);
                    if t_in ^ f_in {
                        let (loop_in, loop_out, keep_cond) = if t_in {
                            (t_id, f_id, cond.clone())
                        } else {
                            (f_id, t_id, invert_cond(cond.clone()))
                        };

                        if !self.emitted.contains(&loop_in) || loop_in == block_id {
                            seq.push(StmtNode::Label(block_id));
                            let inner_loop = ActiveLoop {
                                header: block_id,
                                exit: Some(loop_out),
                            };
                            let rest_body = if loop_in == block_id {
                                StmtNode::Seq(Vec::new())
                            } else {
                                self.emit_region(loop_in, Some(block_id), Some(inner_loop), depth + 1)
                            };

                            if clean_stmts.is_empty() {
                                seq.push(StmtNode::While {
                                    cond: keep_cond,
                                    cond_vas: blk.branch_vas.clone(),
                                    body: Box::new(rest_body),
                                });
                            } else {
                                // Header computes side effects before checking exit condition:
                                // emit semantically exact `while (1) { <header_stmts>; if (!cond) break; <body> }`
                                let mut body_items = vec![
                                    StmtNode::BlockStmts {
                                        block_id,
                                        stmts: clean_stmts,
                                    },
                                    StmtNode::If {
                                        cond: invert_cond(keep_cond),
                                        cond_vas: blk.branch_vas.clone(),
                                        then_branch: Box::new(StmtNode::Break(
                                            blk.branch_vas.last().copied(),
                                        )),
                                        else_branch: None,
                                    },
                                ];
                                body_items.push(rest_body);
                                seq.push(StmtNode::While {
                                    cond: IrExpr::Imm(1),
                                    cond_vas: Vec::new(),
                                    body: Box::new(StmtNode::Seq(body_items)),
                                });
                            }

                            if Some(loop_out) != stop_at {
                                cur_opt = Some(loop_out);
                            }
                            continue;
                        }
                    }
                }

                // Case B: Post-tested `do { ... } while (cond)` loop (single conditional latch back to header)
                if loop_info.latches.len() == 1 {
                    let latch_id = loop_info.latches[0];
                    if let Some(latch_blk) = self.blocks.get(latch_id) {
                        if let (Some(lcond), Some(lt), Some(lf)) = (
                            &latch_blk.branch_cond,
                            latch_blk.true_target,
                            latch_blk.false_target,
                        ) {
                            let (back_cond, exit_blk) = if lt == block_id && !loop_info.body.contains(&lf) {
                                (Some(lcond.clone()), Some(lf))
                            } else if lf == block_id && !loop_info.body.contains(&lt) {
                                (Some(invert_cond(lcond.clone())), Some(lt))
                            } else {
                                (None, None)
                            };
                            if let (Some(dw_cond), Some(loop_out)) = (back_cond, exit_blk) {
                                seq.push(StmtNode::Label(block_id));
                                let inner_loop = ActiveLoop {
                                    header: block_id,
                                    exit: Some(loop_out),
                                };
                                let mut body_parts = Vec::new();
                                if !clean_stmts.is_empty() {
                                    body_parts.push(StmtNode::BlockStmts {
                                        block_id,
                                        stmts: clean_stmts,
                                    });
                                }
                                // Emit body from header's successor(s) stopping before latch (unless header == latch)
                                if latch_id != block_id {
                                    if let (Some(hcond), Some(ht), Some(hf)) =
                                        (&blk.branch_cond, blk.true_target, blk.false_target)
                                    {
                                        let merge = self
                                            .pick_merge(block_id, ht, hf, Some(latch_id));
                                        let t_node = self.emit_region(
                                            ht,
                                            merge,
                                            Some(inner_loop),
                                            depth + 1,
                                        );
                                        let f_node = if Some(hf) != merge {
                                            Some(Box::new(self.emit_region(
                                                hf,
                                                merge,
                                                Some(inner_loop),
                                                depth + 1,
                                            )))
                                        } else {
                                            None
                                        };
                                        body_parts.push(StmtNode::If {
                                            cond: hcond.clone(),
                                            cond_vas: blk.branch_vas.clone(),
                                            then_branch: Box::new(t_node),
                                            else_branch: f_node,
                                        });
                                        if let Some(m) = merge {
                                            if m != latch_id {
                                                body_parts.push(self.emit_region(
                                                    m,
                                                    Some(latch_id),
                                                    Some(inner_loop),
                                                    depth + 1,
                                                ));
                                            }
                                        }
                                    } else if let Some(u) = blk.uncond_target {
                                        if u != latch_id {
                                            body_parts.push(self.emit_region(
                                                u,
                                                Some(latch_id),
                                                Some(inner_loop),
                                                depth + 1,
                                            ));
                                        }
                                    }
                                    // Emit latch block's label + statements inside the do-while body
                                    if self.emitted.insert(latch_id) {
                                        body_parts.push(StmtNode::Label(latch_id));
                                        let l_clean = strip_trailing_jumps(&latch_blk.stmts);
                                        if !l_clean.is_empty() {
                                            body_parts.push(StmtNode::BlockStmts {
                                                block_id: latch_id,
                                                stmts: l_clean,
                                            });
                                        }
                                    }
                                }
                                seq.push(StmtNode::DoWhile {
                                    body: Box::new(StmtNode::Seq(body_parts)),
                                    cond: dw_cond,
                                    cond_vas: latch_blk.branch_vas.clone(),
                                });
                                if Some(loop_out) != stop_at {
                                    cur_opt = Some(loop_out);
                                }
                                continue;
                            }
                        }
                    }
                }
            }

            // Standard block emission
            seq.push(StmtNode::Label(block_id));
            if !clean_stmts.is_empty() {
                seq.push(StmtNode::BlockStmts {
                    block_id,
                    stmts: clean_stmts,
                });
            }

            // 2. Switch / jump table block
            if !blk.switch_cases.is_empty() {
                if let Some(sw_expr) = &blk.switch_expr {
                    let merge = self.ipdom.get(&block_id).copied().or(stop_at);
                    let mut grouped: Vec<(usize, Vec<i64>)> = Vec::new();
                    for &(val, target) in &blk.switch_cases {
                        if let Some(entry) = grouped.iter_mut().find(|(t, _)| *t == target) {
                            entry.1.push(val);
                        } else {
                            grouped.push((target, vec![val]));
                        }
                    }
                    let mut cases = Vec::with_capacity(grouped.len());
                    for (target, vals) in grouped {
                        let body = self.emit_region(target, merge, active_loop, depth + 1);
                        cases.push((vals, body));
                    }
                    let default_branch = blk.switch_default.and_then(|d| {
                        if Some(d) == merge {
                            None
                        } else {
                            Some(Box::new(self.emit_region(d, merge, active_loop, depth + 1)))
                        }
                    });
                    seq.push(StmtNode::Switch {
                        expr: sw_expr.clone(),
                        cond_vas: blk.branch_vas.clone(),
                        cases,
                        default_branch,
                    });
                    if let Some(m) = merge {
                        if Some(m) != stop_at {
                            cur_opt = Some(m);
                        }
                    }
                    continue;
                }
            }

            // 3. Conditional branch (`if / else`) using exact post-dominator merge!
            if let (Some(cond), Some(t_id), Some(f_id)) =
                (&blk.branch_cond, blk.true_target, blk.false_target)
            {
                let merge = self.pick_merge(block_id, t_id, f_id, stop_at);
                let then_node = if Some(t_id) != merge {
                    self.emit_region(t_id, merge, active_loop, depth + 1)
                } else {
                    StmtNode::Seq(Vec::new())
                };
                let else_node = if Some(f_id) != merge {
                    Some(Box::new(self.emit_region(f_id, merge, active_loop, depth + 1)))
                } else {
                    None
                };
                seq.push(StmtNode::If {
                    cond: cond.clone(),
                    cond_vas: blk.branch_vas.clone(),
                    then_branch: Box::new(then_node),
                    else_branch: else_node,
                });
                if let Some(m) = merge {
                    if Some(m) != stop_at {
                        cur_opt = Some(m);
                    }
                }
            } else if let Some(u_id) = blk.uncond_target {
                if Some(u_id) != stop_at {
                    cur_opt = Some(u_id);
                }
            }
        }

        if seq.len() == 1 {
            seq.into_iter().next().unwrap()
        } else {
            StmtNode::Seq(seq)
        }
    }

    fn pick_merge(
        &self,
        branch_blk: usize,
        t_id: usize,
        f_id: usize,
        stop_at: Option<usize>,
    ) -> Option<usize> {
        if let Some(&pd) = self.ipdom.get(&branch_blk) {
            if pd != branch_blk {
                return Some(pd);
            }
        }
        // Fallback when one arm doesn't return (e.g. noreturn panic path)
        if t_id == f_id {
            return Some(t_id);
        }
        stop_at
    }
}

fn prune_unused_labels(node: StmtNode, used: &FxHashSet<usize>, depth: usize) -> StmtNode {
    if depth >= 96 {
        return node;
    }
    match node {
        StmtNode::Label(id) => {
            if used.contains(&id) {
                StmtNode::Label(id)
            } else {
                StmtNode::Seq(Vec::new())
            }
        }
        StmtNode::Seq(items) => {
            let mut out = Vec::new();
            for item in items {
                let p = prune_unused_labels(item, used, depth + 1);
                match p {
                    StmtNode::Seq(inner) => out.extend(inner),
                    other => out.push(other),
                }
            }
            if out.len() == 1 {
                out.into_iter().next().unwrap()
            } else {
                StmtNode::Seq(out)
            }
        }
        StmtNode::If {
            cond,
            cond_vas,
            then_branch,
            else_branch,
        } => StmtNode::If {
            cond,
            cond_vas,
            then_branch: Box::new(prune_unused_labels(*then_branch, used, depth + 1)),
            else_branch: else_branch.map(|e| Box::new(prune_unused_labels(*e, used, depth + 1))),
        },
        StmtNode::While {
            cond,
            cond_vas,
            body,
        } => StmtNode::While {
            cond,
            cond_vas,
            body: Box::new(prune_unused_labels(*body, used, depth + 1)),
        },
        StmtNode::DoWhile {
            body,
            cond,
            cond_vas,
        } => StmtNode::DoWhile {
            body: Box::new(prune_unused_labels(*body, used, depth + 1)),
            cond,
            cond_vas,
        },
        StmtNode::For {
            init,
            cond,
            cond_vas,
            step,
            body,
        } => StmtNode::For {
            init,
            cond,
            cond_vas,
            step,
            body: Box::new(prune_unused_labels(*body, used, depth + 1)),
        },
        StmtNode::Switch {
            expr,
            cond_vas,
            cases,
            default_branch,
        } => StmtNode::Switch {
            expr,
            cond_vas,
            cases: cases
                .into_iter()
                .map(|(vals, b)| (vals, prune_unused_labels(b, used, depth + 1)))
                .collect(),
            default_branch: default_branch.map(|d| Box::new(prune_unused_labels(*d, used, depth + 1))),
        },
        other => other,
    }
}

fn is_empty_node(node: &StmtNode) -> bool {
    match node {
        StmtNode::Seq(items) => items.iter().all(is_empty_node),
        StmtNode::BlockStmts { stmts, .. } => stmts.is_empty(),
        _ => false,
    }
}

fn always_exits(node: &StmtNode) -> bool {
    match node {
        StmtNode::Break(_) | StmtNode::Continue(_) | StmtNode::Goto(_, _) => true,
        StmtNode::BlockStmts { stmts, .. } => {
            matches!(stmts.last(), Some(IrStmt::Return { .. }))
        }
        StmtNode::Seq(items) => items.last().is_some_and(always_exits),
        StmtNode::If {
            then_branch,
            else_branch: Some(e),
            ..
        } => always_exits(then_branch) && always_exits(e),
        _ => false,
    }
}

fn contains_continue(node: &StmtNode) -> bool {
    match node {
        StmtNode::Continue(_) => true,
        StmtNode::Seq(items) => items.iter().any(contains_continue),
        StmtNode::If {
            then_branch,
            else_branch,
            ..
        } => contains_continue(then_branch) || else_branch.as_deref().is_some_and(contains_continue),
        _ => false,
    }
}

fn expr_mentions_var(expr: &IrExpr, var: &str) -> bool {
    match expr {
        IrExpr::Var(v) => v == var,
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => expr_mentions_var(ptr, var),
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            expr_mentions_var(base, var) || expr_mentions_var(index, var)
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            expr_mentions_var(cond, var)
                || expr_mentions_var(then_e, var)
                || expr_mentions_var(else_e, var)
        }
        _ => false,
    }
}

fn extract_const_eq_case(cond: &IrExpr) -> Option<(String, i64)> {
    if let IrExpr::Binary { op: "==", lhs, rhs } = cond {
        if let (IrExpr::Var(v), IrExpr::Imm(c)) = (lhs.as_ref(), rhs.as_ref()) {
            return Some((v.clone(), *c));
        }
        if let (IrExpr::Imm(c), IrExpr::Var(v)) = (lhs.as_ref(), rhs.as_ref()) {
            return Some((v.clone(), *c));
        }
    }
    None
}

fn try_fold_if_chain_to_switch(node: StmtNode) -> StmtNode {
    // Recognize >= 3 cascading `if (x == C1) ... else if (x == C2) ... else if (x == C3) ...`
    let StmtNode::If {
        ref cond,
        else_branch: Some(_),
        ..
    } = node
    else {
        return node;
    };
    let Some((switch_var, _)) = extract_const_eq_case(cond) else {
        return node;
    };

    // Walk chain without consuming first to check length >= 3
    let mut count = 0usize;
    let mut cursor: Option<&StmtNode> = Some(&node);
    while let Some(StmtNode::If {
        cond,
        else_branch,
        ..
    }) = cursor
    {
        if let Some((v, _)) = extract_const_eq_case(cond) {
            if v == switch_var {
                count += 1;
                cursor = else_branch.as_deref();
                continue;
            }
        }
        break;
    }
    if count < 3 {
        return node;
    }

    let mut cases: Vec<(Vec<i64>, StmtNode)> = Vec::new();
    let mut cond_vas = Vec::new();
    let mut cur = Some(node);
    let mut default_branch = None;

    while let Some(n) = cur {
        match n {
            StmtNode::If {
                cond,
                cond_vas: cvas,
                then_branch,
                else_branch,
            } => {
                if let Some((v, val)) = extract_const_eq_case(&cond) {
                    if v == switch_var {
                        for va in cvas {
                            if !cond_vas.contains(&va) {
                                cond_vas.push(va);
                            }
                        }
                        cases.push((vec![val], *then_branch));
                        cur = else_branch.map(|b| *b);
                        continue;
                    }
                }
                default_branch = Some(Box::new(StmtNode::If {
                    cond,
                    cond_vas: cvas,
                    then_branch,
                    else_branch,
                }));
                break;
            }
            other => {
                if !is_empty_node(&other) {
                    default_branch = Some(Box::new(other));
                }
                break;
            }
        }
    }

    StmtNode::Switch {
        expr: IrExpr::Var(switch_var),
        cond_vas,
        cases,
        default_branch,
    }
}

fn refine_ast(node: StmtNode, depth: usize) -> StmtNode {
    if depth >= 96 {
        return node;
    }
    match node {
        StmtNode::Seq(items) => {
            let mut refined: Vec<StmtNode> = Vec::with_capacity(items.len());
            for item in items {
                let r = refine_ast(item, depth + 1);
                match r {
                    StmtNode::Seq(inner) => refined.extend(inner),
                    other if !is_empty_node(&other) => refined.push(other),
                    _ => {}
                }
            }
            // Promote `init; while (cond) { ...; step; }` -> `for (init; cond; step) { ... }`
            let promoted = promote_for_loops(refined);
            if promoted.len() == 1 {
                promoted.into_iter().next().unwrap()
            } else {
                StmtNode::Seq(promoted)
            }
        }
        StmtNode::If {
            cond,
            cond_vas,
            then_branch,
            else_branch,
        } => {
            let t = refine_ast(*then_branch, depth + 1);
            let e = else_branch
                .map(|eb| refine_ast(*eb, depth + 1))
                .filter(|eb| !is_empty_node(eb));

            // 1. Empty then + non-empty else -> invert condition!
            if is_empty_node(&t) {
                if let Some(eb) = e {
                    return refine_ast(
                        StmtNode::If {
                            cond: invert_cond(cond),
                            cond_vas,
                            then_branch: Box::new(eb),
                            else_branch: None,
                        },
                        depth + 1,
                    );
                }
                return StmtNode::Seq(Vec::new());
            }

            // 2. Short-circuit `&&`: `if (A) { if (B) { T } }` (neither has else) -> `if (A && B) { T }`
            if e.is_none() {
                if let StmtNode::If {
                    cond: cond_b,
                    cond_vas: vas_b,
                    then_branch: inner_t,
                    else_branch: None,
                } = t
                {
                    let mut merged_vas = cond_vas;
                    for v in vas_b {
                        if !merged_vas.contains(&v) {
                            merged_vas.push(v);
                        }
                    }
                    return StmtNode::If {
                        cond: IrExpr::Binary {
                            op: "&&",
                            lhs: Box::new(cond),
                            rhs: Box::new(cond_b),
                        },
                        cond_vas: merged_vas,
                        then_branch: inner_t,
                        else_branch: None,
                    };
                }
            }

            // 3. Guard-clause flattening: if `then` always exits (return/break/continue/goto) and `else` exists
            // (and `else` is not an `else if` switch chain), drop the `else` wrapper!
            if let Some(eb) = e {
                let is_else_if = matches!(eb, StmtNode::If { .. });
                if always_exits(&t) && !is_else_if {
                    return refine_ast(
                        StmtNode::Seq(vec![
                            StmtNode::If {
                                cond,
                                cond_vas,
                                then_branch: Box::new(t),
                                else_branch: None,
                            },
                            eb,
                        ]),
                        depth + 1,
                    );
                }
                let built = StmtNode::If {
                    cond,
                    cond_vas,
                    then_branch: Box::new(t),
                    else_branch: Some(Box::new(eb)),
                };
                return try_fold_if_chain_to_switch(built);
            }

            StmtNode::If {
                cond,
                cond_vas,
                then_branch: Box::new(t),
                else_branch: None,
            }
        }
        StmtNode::While {
            cond,
            cond_vas,
            body,
        } => StmtNode::While {
            cond,
            cond_vas,
            body: Box::new(refine_ast(*body, depth + 1)),
        },
        StmtNode::DoWhile {
            body,
            cond,
            cond_vas,
        } => StmtNode::DoWhile {
            body: Box::new(refine_ast(*body, depth + 1)),
            cond,
            cond_vas,
        },
        StmtNode::Switch {
            expr,
            cond_vas,
            cases,
            default_branch,
        } => StmtNode::Switch {
            expr,
            cond_vas,
            cases: cases
                .into_iter()
                .map(|(v, b)| (v, refine_ast(b, depth + 1)))
                .collect(),
            default_branch: default_branch.map(|d| Box::new(refine_ast(*d, depth + 1))),
        },
        other => other,
    }
}

fn promote_for_loops(items: Vec<StmtNode>) -> Vec<StmtNode> {
    let mut out: Vec<StmtNode> = Vec::with_capacity(items.len());
    for item in items {
        if let StmtNode::While {
            cond,
            cond_vas,
            body,
        } = item
        {
            if !contains_continue(&body) {
                if let Some(promoted) = try_promote_single_for(&mut out, &cond, &cond_vas, &body) {
                    out.push(promoted);
                    continue;
                }
            }
            out.push(StmtNode::While {
                cond,
                cond_vas,
                body,
            });
        } else {
            out.push(item);
        }
    }
    out
}

fn try_promote_single_for(
    prev: &mut Vec<StmtNode>,
    cond: &IrExpr,
    cond_vas: &[u64],
    body: &StmtNode,
) -> Option<StmtNode> {
    // Check if the previous node ends in `Assign { dst: iv, expr: init_val }`
    let iv = match prev.last()? {
        StmtNode::BlockStmts { stmts, .. } => match stmts.last()? {
            IrStmt::Assign { dst, .. } => dst.clone(),
            _ => return None,
        },
        _ => return None,
    };
    if !expr_mentions_var(cond, &iv) {
        return None;
    }

    // Check if `body` ends in `iv = iv +/- step`
    let (stripped_body, step_stmt) = pop_trailing_induction_step(body, &iv)?;

    // Pop the init assignment from `prev`
    let init_stmt = match prev.last_mut()? {
        StmtNode::BlockStmts { stmts, .. } => {
            let s = stmts.pop()?;
            if stmts.is_empty() {
                prev.pop();
            }
            s
        }
        _ => return None,
    };

    Some(StmtNode::For {
        init: Box::new(init_stmt),
        cond: cond.clone(),
        cond_vas: cond_vas.to_vec(),
        step: Box::new(step_stmt),
        body: Box::new(stripped_body),
    })
}

fn is_induction_step(stmt: &IrStmt, iv: &str) -> bool {
    if let IrStmt::Assign { dst, expr, .. } = stmt {
        if dst == iv {
            if let IrExpr::Binary {
                op: "+" | "-",
                lhs,
                rhs,
            } = expr
            {
                if matches!(lhs.as_ref(), IrExpr::Var(v) if v == iv)
                    && matches!(rhs.as_ref(), IrExpr::Imm(_) | IrExpr::UImm32(_) | IrExpr::UImm(_))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn pop_trailing_induction_step(body: &StmtNode, iv: &str) -> Option<(StmtNode, IrStmt)> {
    match body {
        StmtNode::BlockStmts { block_id, stmts } => {
            let last = stmts.last()?;
            if is_induction_step(last, iv) {
                let mut rest = stmts.clone();
                let step = rest.pop()?;
                Some((
                    StmtNode::BlockStmts {
                        block_id: *block_id,
                        stmts: rest,
                    },
                    step,
                ))
            } else {
                None
            }
        }
        StmtNode::Seq(items) => {
            let last = items.last()?;
            let (new_last, step) = pop_trailing_induction_step(last, iv)?;
            let mut rest = items[..items.len() - 1].to_vec();
            if !is_empty_node(&new_last) {
                rest.push(new_last);
            }
            Some((StmtNode::Seq(rest), step))
        }
        _ => None,
    }
}
