use crate::decompiler::ir::{IrExpr, IrStmt, LiftedBlock, LiftedFunction};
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
        then_branch: Box<StmtNode>,
        else_branch: Option<Box<StmtNode>>,
    },
    While {
        cond: IrExpr,
        body: Box<StmtNode>,
    },
    DoWhile {
        body: Box<StmtNode>,
        cond: IrExpr,
    },
    Label(usize),
    Goto(usize),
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
    let loops = find_natural_loops(&func.blocks, &idom);

    let mut emitted = FxHashSet::default();
    let mut referenced_labels = FxHashSet::default();
    let mut structurer = Structurer {
        blocks: &func.blocks,
        idom: &idom,
        loops: &loops,
        emitted: &mut emitted,
        referenced_labels: &mut referenced_labels,
    };

    let raw = structurer.emit_region(0, None, 0);

    // Also emit any unreachable blocks at the end if present
    let mut all_nodes = vec![raw];
    for blk in &func.blocks {
        if !emitted.contains(&blk.id) {
            emitted.insert(blk.id);
            all_nodes.push(StmtNode::Label(blk.id));
            all_nodes.push(StmtNode::BlockStmts {
                block_id: blk.id,
                stmts: strip_trailing_jumps(&blk.stmts),
            });
        }
    }

    let combined = if all_nodes.len() == 1 {
        all_nodes.into_iter().next().unwrap_or_else(|| StmtNode::Seq(Vec::new()))
    } else {
        StmtNode::Seq(all_nodes)
    };

    prune_unused_labels(combined, &referenced_labels)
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
    while changed {
        changed = false;
        for &b in rpo {
            if b == 0 {
                continue;
            }
            let Some(b_blk) = blocks.get(b) else {
                continue;
            };
            let preds = &b_blk.preds;
            let mut new_idom = None;
            for &p in preds {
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
) -> FxHashMap<usize, FxHashSet<usize>> {
    let mut loops: FxHashMap<usize, FxHashSet<usize>> = FxHashMap::default();
    for blk in blocks {
        for &(succ, _) in &blk.succs {
            if dominates(idom, succ, blk.id) {
                let entry = loops.entry(succ).or_default();
                entry.insert(succ);
                let mut stack = vec![blk.id];
                while let Some(cur) = stack.pop() {
                    if entry.insert(cur) {
                        if let Some(cblk) = blocks.get(cur) {
                            for &p in &cblk.preds {
                                if !entry.contains(&p) {
                                    stack.push(p);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    loops
}

struct Structurer<'a> {
    blocks: &'a [LiftedBlock],
    idom: &'a FxHashMap<usize, usize>,
    loops: &'a FxHashMap<usize, FxHashSet<usize>>,
    emitted: &'a mut FxHashSet<usize>,
    referenced_labels: &'a mut FxHashSet<usize>,
}

impl<'a> Structurer<'a> {
    fn emit_region(&mut self, block_id: usize, stop_at: Option<usize>, depth: usize) -> StmtNode {
        if Some(block_id) == stop_at {
            return StmtNode::Seq(Vec::new());
        }
        if depth >= 256 || block_id >= self.blocks.len() {
            if block_id < self.blocks.len() && !self.emitted.contains(&block_id) {
                self.referenced_labels.insert(block_id);
                return StmtNode::Goto(block_id);
            }
            return StmtNode::Seq(Vec::new());
        }
        if !self.emitted.insert(block_id) {
            self.referenced_labels.insert(block_id);
            return StmtNode::Goto(block_id);
        }

        let blk = &self.blocks[block_id];
        let mut seq = Vec::new();
        seq.push(StmtNode::Label(block_id));

        let clean_stmts = strip_trailing_jumps(&blk.stmts);
        if !clean_stmts.is_empty() {
            seq.push(StmtNode::BlockStmts {
                block_id,
                stmts: clean_stmts,
            });
        }

        if let Some(loop_body) = self.loops.get(&block_id) {
            if let (Some(cond), Some(t_id), Some(f_id)) =
                (&blk.branch_cond, blk.true_target, blk.false_target)
            {
                let (loop_in, loop_out, neg_cond) = if loop_body.contains(&t_id) && !loop_body.contains(&f_id) {
                    (t_id, f_id, cond.clone())
                } else if loop_body.contains(&f_id) && !loop_body.contains(&t_id) {
                    (
                        f_id,
                        t_id,
                        IrExpr::Unary {
                            op: "!",
                            expr: Box::new(cond.clone()),
                        },
                    )
                } else {
                    (t_id, f_id, cond.clone())
                };

                if loop_body.contains(&loop_in) && !self.emitted.contains(&loop_in) {
                    let body = self.emit_region(loop_in, Some(block_id), depth + 1);
                    seq.push(StmtNode::While {
                        cond: neg_cond,
                        body: Box::new(body),
                    });
                    if Some(loop_out) != stop_at {
                        seq.push(self.emit_region(loop_out, stop_at, depth + 1));
                    }
                    return StmtNode::Seq(seq);
                }
            }
        }

        if let (Some(cond), Some(t_id), Some(f_id)) =
            (&blk.branch_cond, blk.true_target, blk.false_target)
        {
            let merge = self.find_merge(t_id, f_id).or(stop_at);
            let then_node = self.emit_region(t_id, merge, depth + 1);
            let else_node = if Some(f_id) != merge {
                Some(Box::new(self.emit_region(f_id, merge, depth + 1)))
            } else {
                None
            };
            seq.push(StmtNode::If {
                cond: cond.clone(),
                then_branch: Box::new(then_node),
                else_branch: else_node,
            });
            if let Some(m) = merge {
                if Some(m) != stop_at {
                    seq.push(self.emit_region(m, stop_at, depth + 1));
                }
            }
        } else if let Some(u_id) = blk.uncond_target {
            if Some(u_id) != stop_at {
                seq.push(self.emit_region(u_id, stop_at, depth + 1));
            }
        }

        StmtNode::Seq(seq)
    }

    fn find_merge(&self, b1: usize, b2: usize) -> Option<usize> {
        let mut reachable1 = FxHashSet::default();
        let mut stack = vec![b1];
        while let Some(cur) = stack.pop() {
            if reachable1.len() >= 256 {
                break;
            }
            if reachable1.insert(cur) {
                if let Some(blk) = self.blocks.get(cur) {
                    for &(s, _) in &blk.succs {
                        if !reachable1.contains(&s) {
                            stack.push(s);
                        }
                    }
                }
            }
        }
        let mut queue = std::collections::VecDeque::new();
        let mut visited = FxHashSet::default();
        queue.push_back(b2);
        while let Some(cur) = queue.pop_front() {
            if visited.len() >= 256 || !visited.insert(cur) {
                continue;
            }
            if reachable1.contains(&cur) && cur != b1 {
                let _ = self.idom;
                return Some(cur);
            }
            if let Some(blk) = self.blocks.get(cur) {
                for &(s, _) in &blk.succs {
                    queue.push_back(s);
                }
            }
        }
        None
    }
}

fn prune_unused_labels(node: StmtNode, used: &FxHashSet<usize>) -> StmtNode {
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
                let p = prune_unused_labels(item, used);
                if let StmtNode::Seq(ref inner) = p {
                    if inner.is_empty() {
                        continue;
                    }
                }
                out.push(p);
            }
            StmtNode::Seq(out)
        }
        StmtNode::If {
            cond,
            then_branch,
            else_branch,
        } => StmtNode::If {
            cond,
            then_branch: Box::new(prune_unused_labels(*then_branch, used)),
            else_branch: else_branch.map(|e| Box::new(prune_unused_labels(*e, used))),
        },
        StmtNode::While { cond, body } => StmtNode::While {
            cond,
            body: Box::new(prune_unused_labels(*body, used)),
        },
        StmtNode::DoWhile { body, cond } => StmtNode::DoWhile {
            body: Box::new(prune_unused_labels(*body, used)),
            cond,
        },
        other => other,
    }
}
