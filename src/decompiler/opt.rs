use crate::core::types::{AnalysisResult, ProjectAnnotations};
use crate::core::types_db::{parse_function_prototype, TypeDb};
use crate::decompiler::ir::{AbiConv, CallTarget, IrExpr, IrStmt, LiftedBlock, LiftedFunction, LocalDecl};
use rustc_hash::{FxHashMap, FxHashSet};

const MAX_EXPR_DEPTH: usize = 48;

pub fn optimize_function(func: &mut LiftedFunction) {
    if func.blocks.is_empty() {
        return;
    }

    let initial_stmts = total_stmt_count(&func.blocks);
    // Bound optimization rounds on giant mega-functions (e.g. 10k-block IL2CPP tables)
    let max_rounds = if func.blocks.len() > 2000 || initial_stmts > 15_000 {
        1
    } else {
        4
    };

    for _ in 0..max_rounds {
        let before = total_stmt_count(&func.blocks);

        // 1. Algebraic, constant, magic-division, and array-index simplification
        for blk in &mut func.blocks {
            for stmt in &mut blk.stmts {
                simplify_stmt(stmt);
            }
            if let Some(c) = blk.branch_cond.take() {
                blk.branch_cond = Some(simplify_expr(c));
            }
            if let Some(s) = blk.switch_expr.take() {
                blk.switch_expr = Some(simplify_expr(s));
            }
        }

        // 2. Intra-block constant/string/copy propagation & safe single-use temp inlining
        let global_reads = compute_global_reads(&func.blocks);
        let param_set: FxHashSet<String> = func.params.iter().map(|(_, n)| n.clone()).collect();
        for blk in &mut func.blocks {
            propagate_and_inline_block(blk, &global_reads, &param_set);
        }

        // 3. Intra-block Dead Store Elimination (kills interleaved mov/movk & overwritten temps)
        for blk in &mut func.blocks {
            eliminate_intra_block_dead_stores(blk);
        }

        // 4. Global Dead-Local DSE + drop unused CallStmt return captures + self-assign removal
        let global_reads = compute_global_reads(&func.blocks);
        let local_set: FxHashSet<String> = func.locals.iter().map(|l| l.name.clone()).collect();
        for blk in &mut func.blocks {
            eliminate_global_dead_stores(blk, &global_reads, &local_set);
        }

        let after = total_stmt_count(&func.blocks);
        if after == before {
            break;
        }
    }

    // Final algebraic cleanup pass
    for blk in &mut func.blocks {
        for stmt in &mut blk.stmts {
            simplify_stmt(stmt);
        }
        if let Some(c) = blk.branch_cond.take() {
            blk.branch_cond = Some(simplify_expr(c));
        }
        if let Some(s) = blk.switch_expr.take() {
            blk.switch_expr = Some(simplify_expr(s));
        }
    }

    // 5. Refine return type, params, prune dead locals, infer types, and cleanly renumber v1..vN
    finalize_locals_and_signature(func);
}

fn total_stmt_count(blocks: &[LiftedBlock]) -> usize {
    blocks.iter().map(|b| b.stmts.len()).sum()
}

pub fn invert_cond(expr: IrExpr) -> IrExpr {
    match expr {
        IrExpr::Unary { op: "!", expr: inner } => *inner,
        IrExpr::Binary { op, lhs, rhs } => {
            let inv = match op {
                "==" => Some("!="),
                "!=" => Some("=="),
                "<" => Some(">="),
                "<=" => Some(">"),
                ">" => Some("<="),
                ">=" => Some("<"),
                _ => None,
            };
            if let Some(new_op) = inv {
                IrExpr::Binary {
                    op: new_op,
                    lhs,
                    rhs,
                }
            } else {
                IrExpr::Unary {
                    op: "!",
                    expr: Box::new(IrExpr::Binary { op, lhs, rhs }),
                }
            }
        }
        other => IrExpr::Unary {
            op: "!",
            expr: Box::new(other),
        },
    }
}

fn is_comparison_op(op: &str) -> bool {
    matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=")
}

fn expr_const_u64(expr: &IrExpr) -> Option<u64> {
    match expr {
        IrExpr::Imm(n) => Some(*n as u64),
        IrExpr::UImm32(n) => Some(*n as u64),
        IrExpr::UImm(n) => Some(*n),
        _ => None,
    }
}

fn expr_const_i64(expr: &IrExpr) -> Option<i64> {
    match expr {
        IrExpr::Imm(n) => Some(*n),
        IrExpr::UImm32(n) => Some(*n as i64),
        IrExpr::UImm(n) => Some(*n as i64),
        _ => None,
    }
}

fn expr_depth(expr: &IrExpr) -> usize {
    match expr {
        IrExpr::Var(_)
        | IrExpr::Imm(_)
        | IrExpr::UImm32(_)
        | IrExpr::UImm(_)
        | IrExpr::FloatImm(_)
        | IrExpr::StrLit { .. }
        | IrExpr::Symbol { .. } => 1,
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => 1 + expr_depth(ptr),
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            1 + expr_depth(base).max(expr_depth(index))
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            1 + expr_depth(cond).max(expr_depth(then_e)).max(expr_depth(else_e))
        }
        IrExpr::Call { .. } => 99,
    }
}

fn expr_has_call(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Call { .. } => true,
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => expr_has_call(ptr),
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            expr_has_call(base) || expr_has_call(index)
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            expr_has_call(cond) || expr_has_call(then_e) || expr_has_call(else_e)
        }
        _ => false,
    }
}

fn expr_reads_memory(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Deref { .. } | IrExpr::Index { .. } | IrExpr::FieldAccess { .. } => true,
        IrExpr::AddrOf(e) | IrExpr::Unary { expr: e, .. } | IrExpr::Cast { expr: e, .. } => {
            expr_reads_memory(e)
        }
        IrExpr::Binary { lhs, rhs, .. } | IrExpr::HighMul { lhs, rhs, .. } => {
            expr_reads_memory(lhs) || expr_reads_memory(rhs)
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            expr_reads_memory(cond) || expr_reads_memory(then_e) || expr_reads_memory(else_e)
        }
        IrExpr::Call { .. } => true,
        _ => false,
    }
}

fn recover_magic_divisor(magic: u64, shift: u32, bits: u8) -> Option<i64> {
    if magic < 0x10000 {
        return None;
    }
    let total_shift = (bits as u32) + shift;
    if total_shift < 32 || total_shift > 126 {
        return None;
    }
    let two_pow = 1u128 << total_shift;
    let m = magic as u128;
    let d = (two_pow + m / 2) / m;
    if !(3..=10000).contains(&d) {
        return None;
    }
    let expected_ceil = (two_pow + d - 1) / d;
    let expected_floor = two_pow / d;
    if m == expected_ceil || m == expected_floor || m == expected_floor + 1 {
        Some(d as i64)
    } else {
        None
    }
}

pub fn simplify_expr(expr: IrExpr) -> IrExpr {
    simplify_expr_inner(expr, 0)
}

fn simplify_expr_inner(expr: IrExpr, depth: usize) -> IrExpr {
    if depth >= MAX_EXPR_DEPTH {
        return expr;
    }
    let next_d = depth + 1;
    match expr {
        IrExpr::Unary { op, expr } => {
            let inner = simplify_expr_inner(*expr, next_d);
            if op == "!" {
                return invert_cond(inner);
            }
            if op == "-" {
                if let IrExpr::Imm(n) = inner {
                    return IrExpr::Imm(n.wrapping_neg());
                }
                if let IrExpr::Unary { op: "-", expr: deep } = inner {
                    return *deep;
                }
            }
            if op == "~" {
                if let IrExpr::Imm(n) = inner {
                    return IrExpr::Imm(!n);
                }
                if let IrExpr::Unary { op: "~", expr: deep } = inner {
                    return *deep;
                }
            }
            IrExpr::Unary {
                op,
                expr: Box::new(inner),
            }
        }
        IrExpr::Deref { ptr, size, signed } => {
            let p = simplify_expr_inner(*ptr, next_d);
            // *(&x) -> x
            if let IrExpr::AddrOf(inner) = p {
                if matches!(inner.as_ref(), IrExpr::Var(_) | IrExpr::Symbol { .. }) {
                    return *inner;
                }
                return IrExpr::Deref {
                    ptr: Box::new(IrExpr::AddrOf(inner)),
                    size,
                    signed,
                };
            }
            // *(T *)(base + idx * size) or *(T *)(base + (idx << k)) -> ((T *)base)[idx]
            if let IrExpr::Binary { op: "+", lhs, rhs } = p {
                if let Some((base, idx)) = extract_scaled_index(&lhs, &rhs, size) {
                    return IrExpr::Index {
                        base: Box::new(base),
                        index: Box::new(idx),
                        elem_size: size,
                        signed,
                    };
                }
                return IrExpr::Deref {
                    ptr: Box::new(IrExpr::Binary { op: "+", lhs, rhs }),
                    size,
                    signed,
                };
            }
            IrExpr::Deref {
                ptr: Box::new(p),
                size,
                signed,
            }
        }
        IrExpr::Index {
            base,
            index,
            elem_size,
            signed,
        } => IrExpr::Index {
            base: Box::new(simplify_expr_inner(*base, next_d)),
            index: Box::new(simplify_expr_inner(*index, next_d)),
            elem_size,
            signed,
        },
        IrExpr::FieldAccess {
            base,
            offset,
            field_name,
            is_ptr,
            size,
        } => IrExpr::FieldAccess {
            base: Box::new(simplify_expr_inner(*base, next_d)),
            offset,
            field_name,
            is_ptr,
            size,
        },
        IrExpr::AddrOf(inner) => IrExpr::AddrOf(Box::new(simplify_expr_inner(*inner, next_d))),
        IrExpr::Cast { ty, expr } => {
            let inner = simplify_expr_inner(*expr, next_d);
            // Eliminate redundant identical nested casts
            if let IrExpr::Cast { ty: ref inner_ty, .. } = inner {
                if inner_ty == &ty {
                    return inner;
                }
            }
            IrExpr::Cast {
                ty,
                expr: Box::new(inner),
            }
        }
        IrExpr::HighMul {
            lhs,
            rhs,
            signed,
            bits,
        } => {
            let l = simplify_expr_inner(*lhs, next_d);
            let r = simplify_expr_inner(*rhs, next_d);
            if let Some(m) = expr_const_u64(&r) {
                if let Some(d) = recover_magic_divisor(m, 0, bits) {
                    return IrExpr::Binary {
                        op: "/",
                        lhs: Box::new(l),
                        rhs: Box::new(IrExpr::Imm(d)),
                    };
                }
            }
            if let Some(m) = expr_const_u64(&l) {
                if let Some(d) = recover_magic_divisor(m, 0, bits) {
                    return IrExpr::Binary {
                        op: "/",
                        lhs: Box::new(r),
                        rhs: Box::new(IrExpr::Imm(d)),
                    };
                }
            }
            IrExpr::HighMul {
                lhs: Box::new(l),
                rhs: Box::new(r),
                signed,
                bits,
            }
        }
        IrExpr::Binary { op, lhs, rhs } => {
            let l = simplify_expr_inner(*lhs, next_d);
            let r = simplify_expr_inner(*rhs, next_d);

            // Magic-multiplier division recovery: HighMul(x, M) >> S -> x / D
            if op == ">>" {
                if let Some(shift) = expr_const_i64(&r) {
                    if shift >= 0 && shift < 64 {
                        if let IrExpr::HighMul {
                            lhs: ref hl,
                            rhs: ref hr,
                            bits,
                            ..
                        } = l
                        {
                            if let Some(m) = expr_const_u64(hr) {
                                if let Some(d) = recover_magic_divisor(m, shift as u32, bits) {
                                    return IrExpr::Binary {
                                        op: "/",
                                        lhs: hl.clone(),
                                        rhs: Box::new(IrExpr::Imm(d)),
                                    };
                                }
                            }
                            if let Some(m) = expr_const_u64(hl) {
                                if let Some(d) = recover_magic_divisor(m, shift as u32, bits) {
                                    return IrExpr::Binary {
                                        op: "/",
                                        lhs: hr.clone(),
                                        rhs: Box::new(IrExpr::Imm(d)),
                                    };
                                }
                            }
                        }
                        // Also `(x * M) >> S` with S >= 32
                        if shift >= 32 {
                            if let IrExpr::Binary {
                                op: "*",
                                lhs: ref ml,
                                rhs: ref mr,
                            } = l
                            {
                                if let Some(m) = expr_const_u64(mr) {
                                    if let Some(d) = recover_magic_divisor(m, (shift - 32) as u32, 32) {
                                        return IrExpr::Binary {
                                            op: "/",
                                            lhs: ml.clone(),
                                            rhs: Box::new(IrExpr::Imm(d)),
                                        };
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Modulo recovery: `x - (x / d) * d` -> `x % d`
            if op == "-" {
                if let IrExpr::Binary {
                    op: "*",
                    lhs: ref ml,
                    rhs: ref mr,
                } = r
                {
                    if let (
                        IrExpr::Binary {
                            op: "/",
                            lhs: dl,
                            rhs: dr,
                        },
                        Some(d2),
                    ) = (ml.as_ref(), expr_const_i64(mr))
                    {
                        if expr_const_i64(dr) == Some(d2) && expr_eq(&l, dl) {
                            return IrExpr::Binary {
                                op: "%",
                                lhs: Box::new(l),
                                rhs: Box::new(IrExpr::Imm(d2)),
                            };
                        }
                    }
                }
            }

            // Constant folding (preserve u32/u64 literals cleanly)
            if let (Some(a), Some(b)) = (expr_const_i64(&l), expr_const_i64(&r)) {
                let folded = match op {
                    "+" => Some(a.wrapping_add(b)),
                    "-" => Some(a.wrapping_sub(b)),
                    "*" => Some(a.wrapping_mul(b)),
                    "&" => Some(a & b),
                    "|" => Some(a | b),
                    "^" => Some(a ^ b),
                    "<<" if (0..64).contains(&b) => Some(a.wrapping_shl(b as u32)),
                    ">>" if (0..64).contains(&b) => Some(((a as u64) >> (b as u32)) as i64),
                    "/" if b != 0 => Some(a.wrapping_div(b)),
                    "%" if b != 0 => Some(a.wrapping_rem(b)),
                    _ => None,
                };
                if let Some(res) = folded {
                    return IrExpr::Imm(res);
                }
            }

            // Comparison vs 0 cleanup: `(a == b) != 0` -> `a == b`, `(a == b) == 0` -> `a != b`
            if (op == "!=" || op == "==") && expr_const_i64(&r) == Some(0) {
                if let IrExpr::Binary { op: inner_op, .. } = &l {
                    if is_comparison_op(inner_op) {
                        return if op == "!=" { l } else { invert_cond(l) };
                    }
                }
            }

            // Identity & zero rules
            match (op, expr_const_i64(&r)) {
                ("+" | "-" | "|" | "^" | "<<" | ">>", Some(0)) => return l,
                ("*", Some(1)) | ("/", Some(1)) => return l,
                ("*" | "&", Some(0)) => return IrExpr::Imm(0),
                _ => {}
            }
            if op == "+" && expr_const_i64(&l) == Some(0) {
                return r;
            }
            if op == "*" && expr_const_i64(&l) == Some(1) {
                return r;
            }
            if (op == "^" || op == "-") && expr_eq(&l, &r) {
                return IrExpr::Imm(0);
            }

            // Associative constant folding: (x + c1) + c2 -> x + (c1 + c2)
            if matches!(op, "+" | "-") {
                if let (
                    IrExpr::Binary {
                        op: inner_op @ ("+" | "-"),
                        lhs: inner_l,
                        rhs: inner_r,
                    },
                    Some(c2),
                ) = (&l, expr_const_i64(&r))
                {
                    if let Some(c1) = expr_const_i64(inner_r) {
                        let signed1 = if *inner_op == "-" { -c1 } else { c1 };
                        let signed2 = if op == "-" { -c2 } else { c2 };
                        let total = signed1.wrapping_add(signed2);
                        if total == 0 {
                            return (**inner_l).clone();
                        }
                        return IrExpr::Binary {
                            op: if total > 0 { "+" } else { "-" },
                            lhs: inner_l.clone(),
                            rhs: Box::new(IrExpr::Imm(total.abs())),
                        };
                    }
                }
            }

            IrExpr::Binary {
                op,
                lhs: Box::new(l),
                rhs: Box::new(r),
            }
        }
        IrExpr::Ternary {
            cond,
            then_e,
            else_e,
        } => IrExpr::Ternary {
            cond: Box::new(simplify_expr_inner(*cond, next_d)),
            then_e: Box::new(simplify_expr_inner(*then_e, next_d)),
            else_e: Box::new(simplify_expr_inner(*else_e, next_d)),
        },
        IrExpr::Call { target, args } => {
            let new_target = match target {
                CallTarget::Indirect(e) => CallTarget::Indirect(Box::new(simplify_expr_inner(*e, next_d))),
                other => other,
            };
            let new_args = args.into_iter().map(|a| simplify_expr_inner(a, next_d)).collect();
            IrExpr::Call {
                target: new_target,
                args: new_args,
            }
        }
        other => other,
    }
}

fn extract_scaled_index(lhs: &IrExpr, rhs: &IrExpr, elem_size: u8) -> Option<(IrExpr, IrExpr)> {
    if elem_size <= 1 {
        return None;
    }
    let scale_shift = match elem_size {
        2 => 1i64,
        4 => 2i64,
        8 => 3i64,
        _ => return None,
    };
    let check_scaled = |e: &IrExpr| -> Option<IrExpr> {
        match e {
            IrExpr::Binary { op: "*", lhs: a, rhs: b } => {
                if expr_const_i64(b) == Some(i64::from(elem_size)) {
                    Some((**a).clone())
                } else if expr_const_i64(a) == Some(i64::from(elem_size)) {
                    Some((**b).clone())
                } else {
                    None
                }
            }
            IrExpr::Binary { op: "<<", lhs: a, rhs: b }
                if expr_const_i64(b) == Some(scale_shift) =>
            {
                Some((**a).clone())
            }
            _ => None,
        }
    };
    if let Some(idx) = check_scaled(rhs) {
        return Some((lhs.clone(), idx));
    }
    if let Some(idx) = check_scaled(lhs) {
        return Some((rhs.clone(), idx));
    }
    None
}

fn expr_eq(a: &IrExpr, b: &IrExpr) -> bool {
    match (a, b) {
        (IrExpr::Var(x), IrExpr::Var(y)) => x == y,
        (IrExpr::Imm(x), IrExpr::Imm(y)) => x == y,
        (IrExpr::UImm32(x), IrExpr::UImm32(y)) => x == y,
        (IrExpr::UImm(x), IrExpr::UImm(y)) => x == y,
        (IrExpr::Symbol { va: x, .. }, IrExpr::Symbol { va: y, .. }) => x == y,
        _ => false,
    }
}

fn simplify_stmt(stmt: &mut IrStmt) {
    match stmt {
        IrStmt::Assign { expr, .. } => {
            let e = std::mem::replace(expr, IrExpr::Imm(0));
            *expr = simplify_expr(e);
        }
        IrStmt::Store { ptr, value, .. } => {
            let p = std::mem::replace(ptr, IrExpr::Imm(0));
            let v = std::mem::replace(value, IrExpr::Imm(0));
            *ptr = simplify_expr(p);
            *value = simplify_expr(v);
        }
        IrStmt::StoreIndex {
            base, index, value, ..
        } => {
            let b = std::mem::replace(base, IrExpr::Imm(0));
            let i = std::mem::replace(index, IrExpr::Imm(0));
            let v = std::mem::replace(value, IrExpr::Imm(0));
            *base = simplify_expr(b);
            *index = simplify_expr(i);
            *value = simplify_expr(v);
        }
        IrStmt::StoreField { base, value, .. } => {
            let b = std::mem::replace(base, IrExpr::Imm(0));
            let v = std::mem::replace(value, IrExpr::Imm(0));
            *base = simplify_expr(b);
            *value = simplify_expr(v);
        }
        IrStmt::CallStmt { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                let inner = std::mem::replace(e.as_mut(), IrExpr::Imm(0));
                **e = simplify_expr(inner);
            }
            for a in args {
                let old = std::mem::replace(a, IrExpr::Imm(0));
                *a = simplify_expr(old);
            }
        }
        IrStmt::Return { value: Some(v), .. } => {
            let old = std::mem::replace(v, IrExpr::Imm(0));
            *v = simplify_expr(old);
        }
        IrStmt::CondJump { cond, .. } => {
            let old = std::mem::replace(cond, IrExpr::Imm(0));
            *cond = simplify_expr(old);
        }
        _ => {}
    }
}

fn collect_expr_reads(expr: &IrExpr, counts: &mut FxHashMap<String, usize>) {
    match expr {
        IrExpr::Var(v) => {
            *counts.entry(v.clone()).or_insert(0) += 1;
        }
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => collect_expr_reads(ptr, counts),
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            collect_expr_reads(base, counts);
            collect_expr_reads(index, counts);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            collect_expr_reads(cond, counts);
            collect_expr_reads(then_e, counts);
            collect_expr_reads(else_e, counts);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                collect_expr_reads(e, counts);
            }
            for a in args {
                collect_expr_reads(a, counts);
            }
        }
        _ => {}
    }
}

fn collect_expr_vars_set(expr: &IrExpr, out: &mut FxHashSet<String>) {
    match expr {
        IrExpr::Var(v) => {
            out.insert(v.clone());
        }
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => collect_expr_vars_set(ptr, out),
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            collect_expr_vars_set(base, out);
            collect_expr_vars_set(index, out);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            collect_expr_vars_set(cond, out);
            collect_expr_vars_set(then_e, out);
            collect_expr_vars_set(else_e, out);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                collect_expr_vars_set(e, out);
            }
            for a in args {
                collect_expr_vars_set(a, out);
            }
        }
        _ => {}
    }
}

fn collect_stmt_reads(stmt: &IrStmt, counts: &mut FxHashMap<String, usize>) {
    match stmt {
        IrStmt::Assign { expr, .. } => collect_expr_reads(expr, counts),
        IrStmt::Store { ptr, value, .. } => {
            collect_expr_reads(ptr, counts);
            collect_expr_reads(value, counts);
        }
        IrStmt::StoreIndex {
            base, index, value, ..
        } => {
            collect_expr_reads(base, counts);
            collect_expr_reads(index, counts);
            collect_expr_reads(value, counts);
        }
        IrStmt::StoreField { base, value, .. } => {
            collect_expr_reads(base, counts);
            collect_expr_reads(value, counts);
        }
        IrStmt::CallStmt { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                collect_expr_reads(e, counts);
            }
            for a in args {
                collect_expr_reads(a, counts);
            }
        }
        IrStmt::Return { value: Some(v), .. } => collect_expr_reads(v, counts),
        IrStmt::CondJump { cond, .. } => collect_expr_reads(cond, counts),
        _ => {}
    }
}

fn compute_global_reads(blocks: &[LiftedBlock]) -> FxHashMap<String, usize> {
    let mut counts = FxHashMap::default();
    for blk in blocks {
        for stmt in &blk.stmts {
            // Skip CondJump in counting since branch_cond holds the same expression (avoid double count!)
            if matches!(stmt, IrStmt::CondJump { .. }) {
                continue;
            }
            collect_stmt_reads(stmt, &mut counts);
        }
        if let Some(cond) = &blk.branch_cond {
            collect_expr_reads(cond, &mut counts);
        }
        if let Some(sw) = &blk.switch_expr {
            collect_expr_reads(sw, &mut counts);
        }
    }
    counts
}

struct InlineCandidate {
    stmt_idx: usize,
    expr: IrExpr,
    vas: Vec<u64>,
    deps: FxHashSet<String>,
    reads_mem: bool,
}

fn is_propagatable_atom(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Imm(_)
        | IrExpr::UImm32(_)
        | IrExpr::UImm(_)
        | IrExpr::FloatImm(_)
        | IrExpr::StrLit { .. }
        | IrExpr::Symbol { .. } => true,
        IrExpr::AddrOf(inner) => matches!(inner.as_ref(), IrExpr::Var(_) | IrExpr::Symbol { .. }),
        _ => false,
    }
}

fn subst_expr(
    expr: &mut IrExpr,
    atom_env: &FxHashMap<String, (IrExpr, Vec<u64>)>,
    inline_env: &mut FxHashMap<String, InlineCandidate>,
    consumed_stmts: &mut FxHashSet<usize>,
    merged_vas: &mut Vec<u64>,
) {
    match expr {
        IrExpr::Var(name) => {
            if let Some(cand) = inline_env.remove(name.as_str()) {
                consumed_stmts.insert(cand.stmt_idx);
                for v in cand.vas {
                    if !merged_vas.contains(&v) {
                        merged_vas.push(v);
                    }
                }
                *expr = cand.expr;
            } else if let Some((val, vas)) = atom_env.get(name.as_str()) {
                for &v in vas {
                    if !merged_vas.contains(&v) {
                        merged_vas.push(v);
                    }
                }
                *expr = val.clone();
            }
        }
        IrExpr::Deref { ptr, .. }
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => {
            subst_expr(ptr, atom_env, inline_env, consumed_stmts, merged_vas);
        }
        IrExpr::AddrOf(_) => {
            // Never replace `&var_18` with a constant value!
        }
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            subst_expr(base, atom_env, inline_env, consumed_stmts, merged_vas);
            subst_expr(index, atom_env, inline_env, consumed_stmts, merged_vas);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            subst_expr(cond, atom_env, inline_env, consumed_stmts, merged_vas);
            subst_expr(then_e, atom_env, inline_env, consumed_stmts, merged_vas);
            subst_expr(else_e, atom_env, inline_env, consumed_stmts, merged_vas);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                subst_expr(e, atom_env, inline_env, consumed_stmts, merged_vas);
            }
            for a in args {
                subst_expr(a, atom_env, inline_env, consumed_stmts, merged_vas);
            }
        }
        _ => {}
    }
}

fn invalidate_var_deps(
    modified: &str,
    atom_env: &mut FxHashMap<String, (IrExpr, Vec<u64>)>,
    inline_env: &mut FxHashMap<String, InlineCandidate>,
) {
    // atom_env only stores constants/strings/symbols/AddrOf (no register value deps) -> O(1) remove!
    atom_env.remove(modified);
    inline_env.remove(modified);
    inline_env.retain(|_, cand| !cand.deps.contains(modified));
}

fn propagate_and_inline_block(
    blk: &mut LiftedBlock,
    global_reads: &FxHashMap<String, usize>,
    param_set: &FxHashSet<String>,
) {
    let mut atom_env: FxHashMap<String, (IrExpr, Vec<u64>)> = FxHashMap::default();
    let mut inline_env: FxHashMap<String, InlineCandidate> = FxHashMap::default();
    let mut consumed_stmts: FxHashSet<usize> = FxHashSet::default();

    for idx in 0..blk.stmts.len() {
        let mut extra_vas = Vec::new();
        match &mut blk.stmts[idx] {
            IrStmt::Assign {
                dst,
                expr,
                source_vas,
                va,
                comment,
            } => {
                subst_expr(
                    expr,
                    &atom_env,
                    &mut inline_env,
                    &mut consumed_stmts,
                    &mut extra_vas,
                );
                for v in &extra_vas {
                    if !source_vas.contains(v) {
                        source_vas.push(*v);
                    }
                }
                let dst_name = dst.clone();
                let new_expr = simplify_expr(expr.clone());
                *expr = new_expr.clone();
                let vas = if source_vas.is_empty() {
                    vec![*va]
                } else {
                    source_vas.clone()
                };

                invalidate_var_deps(&dst_name, &mut atom_env, &mut inline_env);

                // Register constant/string/symbol atom for propagation
                if is_propagatable_atom(&new_expr) {
                    atom_env.insert(dst_name.clone(), (new_expr.clone(), vas.clone()));
                }

                // Register single-use pure temporary for inlining (keep commented or stack vars intact)
                let reads = global_reads.get(&dst_name).copied().unwrap_or(0);
                let is_auto_temp = dst_name.starts_with('v')
                    && dst_name[1..].chars().all(|c| c.is_ascii_digit())
                    && !param_set.contains(&dst_name);
                if is_auto_temp
                    && reads == 1
                    && comment.is_none()
                    && !expr_has_call(&new_expr)
                    && expr_depth(&new_expr) <= 4
                {
                    let mut deps = FxHashSet::default();
                    collect_expr_vars_set(&new_expr, &mut deps);
                    if !deps.contains(&dst_name) {
                        let reads_mem = expr_reads_memory(&new_expr);
                        inline_env.insert(
                            dst_name,
                            InlineCandidate {
                                stmt_idx: idx,
                                expr: new_expr,
                                vas,
                                deps,
                                reads_mem,
                            },
                        );
                    }
                }
            }
            IrStmt::Store {
                ptr,
                value,
                source_vas,
                ..
            } => {
                subst_expr(ptr, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                subst_expr(value, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                for v in extra_vas {
                    if !source_vas.contains(&v) {
                        source_vas.push(v);
                    }
                }
                inline_env.retain(|_, c| !c.reads_mem);
            }
            IrStmt::StoreIndex {
                base,
                index,
                value,
                source_vas,
                ..
            } => {
                subst_expr(base, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                subst_expr(index, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                subst_expr(value, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                for v in extra_vas {
                    if !source_vas.contains(&v) {
                        source_vas.push(v);
                    }
                }
                inline_env.retain(|_, c| !c.reads_mem);
            }
            IrStmt::StoreField {
                base,
                value,
                source_vas,
                ..
            } => {
                subst_expr(base, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                subst_expr(value, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                for v in extra_vas {
                    if !source_vas.contains(&v) {
                        source_vas.push(v);
                    }
                }
                inline_env.retain(|_, c| !c.reads_mem);
            }
            IrStmt::CallStmt {
                result,
                target,
                args,
                source_vas,
                ..
            } => {
                if let CallTarget::Indirect(e) = target {
                    subst_expr(e, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                }
                for a in args {
                    subst_expr(a, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                }
                for v in extra_vas {
                    if !source_vas.contains(&v) {
                        source_vas.push(v);
                    }
                }
                if let Some(res) = result {
                    invalidate_var_deps(res, &mut atom_env, &mut inline_env);
                }
                inline_env.retain(|_, c| !c.reads_mem);
            }
            IrStmt::Return {
                value: Some(v),
                source_vas,
                ..
            } => {
                subst_expr(v, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
                for ev in extra_vas {
                    if !source_vas.contains(&ev) {
                        source_vas.push(ev);
                    }
                }
            }
            IrStmt::CondJump { .. } => {
                // Handled via blk.branch_cond below
            }
            _ => {}
        }
    }

    if let Some(cond) = &mut blk.branch_cond {
        let mut extra_vas = Vec::new();
        subst_expr(cond, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
        for v in extra_vas {
            if !blk.branch_vas.contains(&v) {
                blk.branch_vas.push(v);
            }
        }
    }
    if let Some(sw) = &mut blk.switch_expr {
        let mut extra_vas = Vec::new();
        subst_expr(sw, &atom_env, &mut inline_env, &mut consumed_stmts, &mut extra_vas);
        for v in extra_vas {
            if !blk.branch_vas.contains(&v) {
                blk.branch_vas.push(v);
            }
        }
    }

    if !consumed_stmts.is_empty() {
        let mut keep_idx = 0usize;
        blk.stmts.retain(|_| {
            let keep = !consumed_stmts.contains(&keep_idx);
            keep_idx += 1;
            keep
        });
    }
}

fn eliminate_intra_block_dead_stores(blk: &mut LiftedBlock) {
    // Walk backwards: if `v` is unconditionally overwritten later in this block before any read,
    // kill the earlier pure assignment and merge its VAs into the overwriting statement.
    let mut overwritten_at: FxHashMap<String, usize> = FxHashMap::default();
    let mut dead_indices: FxHashSet<usize> = FxHashSet::default();
    let mut va_merges: Vec<(usize, Vec<u64>)> = Vec::new();

    // Reads in branch_cond / switch_expr happen at end of block (so nothing is overwritten after them)
    for idx in (0..blk.stmts.len()).rev() {
        let stmt = &blk.stmts[idx];
        if matches!(stmt, IrStmt::CondJump { .. } | IrStmt::Jump { .. }) {
            continue;
        }
        let mut reads = FxHashSet::default();
        match stmt {
            IrStmt::Assign {
                dst,
                expr,
                comment,
                ..
            } => {
                // Self-assignment `v = v;` is always a dead no-op
                if let IrExpr::Var(src) = expr {
                    if src == dst && comment.is_none() {
                        dead_indices.insert(idx);
                        continue;
                    }
                }
                if let Some(&later_idx) = overwritten_at.get(dst) {
                    if !expr_has_call(expr) && comment.is_none() {
                        dead_indices.insert(idx);
                        va_merges.push((later_idx, stmt.all_vas()));
                        continue;
                    }
                }
                collect_expr_vars_set(expr, &mut reads);
                // dst is written here (so earlier writes to dst are dead unless read by this RHS)
                overwritten_at.insert(dst.clone(), idx);
                for r in reads {
                    overwritten_at.remove(&r);
                }
            }
            IrStmt::Store { ptr, value, .. } => {
                collect_expr_vars_set(ptr, &mut reads);
                collect_expr_vars_set(value, &mut reads);
                for r in reads {
                    overwritten_at.remove(&r);
                }
            }
            IrStmt::StoreIndex {
                base, index, value, ..
            } => {
                collect_expr_vars_set(base, &mut reads);
                collect_expr_vars_set(index, &mut reads);
                collect_expr_vars_set(value, &mut reads);
                for r in reads {
                    overwritten_at.remove(&r);
                }
            }
            IrStmt::StoreField { base, value, .. } => {
                collect_expr_vars_set(base, &mut reads);
                collect_expr_vars_set(value, &mut reads);
                for r in reads {
                    overwritten_at.remove(&r);
                }
            }
            IrStmt::CallStmt {
                result,
                target,
                args,
                ..
            } => {
                if let CallTarget::Indirect(e) = target {
                    collect_expr_vars_set(e, &mut reads);
                }
                for a in args {
                    collect_expr_vars_set(a, &mut reads);
                }
                if let Some(res) = result {
                    overwritten_at.insert(res.clone(), idx);
                }
                for r in reads {
                    overwritten_at.remove(&r);
                }
            }
            IrStmt::Return { value: Some(v), .. } => {
                collect_expr_vars_set(v, &mut reads);
                for r in reads {
                    overwritten_at.remove(&r);
                }
            }
            _ => {}
        }
    }

    for (target_idx, vas) in va_merges {
        if let Some(s) = blk.stmts.get_mut(target_idx) {
            s.add_source_vas(&vas);
        }
    }
    if !dead_indices.is_empty() {
        let mut i = 0usize;
        blk.stmts.retain(|_| {
            let keep = !dead_indices.contains(&i);
            i += 1;
            keep
        });
    }
}

fn eliminate_global_dead_stores(
    blk: &mut LiftedBlock,
    global_reads: &FxHashMap<String, usize>,
    local_set: &FxHashSet<String>,
) {
    let mut new_stmts = Vec::with_capacity(blk.stmts.len());
    for stmt in std::mem::take(&mut blk.stmts) {
        match stmt {
            IrStmt::Assign {
                va,
                source_vas,
                dst,
                expr,
                comment,
            } => {
                let reads = global_reads.get(&dst).copied().unwrap_or(0);
                // Self-assign
                if let IrExpr::Var(ref s) = expr {
                    if s == &dst && comment.is_none() {
                        continue;
                    }
                }
                if reads == 0 && local_set.contains(&dst) && comment.is_none() {
                    if let IrExpr::Call { target, args } = expr {
                        new_stmts.push(IrStmt::CallStmt {
                            va,
                            source_vas,
                            result: None,
                            target,
                            args,
                            comment,
                        });
                    } else if !expr_has_call(&expr) {
                        // Pure dead assignment to unread local -> eliminate!
                        continue;
                    } else {
                        new_stmts.push(IrStmt::Assign {
                            va,
                            source_vas,
                            dst,
                            expr,
                            comment,
                        });
                    }
                } else {
                    new_stmts.push(IrStmt::Assign {
                        va,
                        source_vas,
                        dst,
                        expr,
                        comment,
                    });
                }
            }
            IrStmt::CallStmt {
                va,
                source_vas,
                result,
                target,
                args,
                comment,
            } => {
                let kept_res = result.filter(|r| {
                    !local_set.contains(r) || global_reads.get(r).copied().unwrap_or(0) > 0
                });
                new_stmts.push(IrStmt::CallStmt {
                    va,
                    source_vas,
                    result: kept_res,
                    target,
                    args,
                    comment,
                });
            }
            other => new_stmts.push(other),
        }
    }
    blk.stmts = new_stmts;
}

fn finalize_locals_and_signature(func: &mut LiftedFunction) {
    // 1. Check whether any return actually returns a value
    let mut has_ret_value = false;
    for blk in &func.blocks {
        for stmt in &blk.stmts {
            if matches!(stmt, IrStmt::Return { value: Some(_), .. }) {
                has_ret_value = true;
                break;
            }
        }
    }
    if !has_ret_value {
        func.return_type = "void".to_string();
    }

    // 2. Collect referenced variables in order of first appearance & infer safe integer/float types
    let mut referenced_order: Vec<String> = Vec::new();
    let mut referenced_set: FxHashSet<String> = FxHashSet::default();
    let mut inferred_types: FxHashMap<String, String> = FxHashMap::default();
    let mut used_as_int_or_arith: FxHashSet<String> = FxHashSet::default();
    let mut used_in_bitwise_or_index: FxHashSet<String> = FxHashSet::default();
    let mut non_str_assigned: FxHashSet<String> = FxHashSet::default();

    let record = |name: &str, order: &mut Vec<String>, set: &mut FxHashSet<String>| {
        if set.insert(name.to_string()) {
            order.push(name.to_string());
        }
    };

    for blk in &func.blocks {
        for stmt in &blk.stmts {
            if matches!(stmt, IrStmt::CondJump { .. }) {
                continue;
            }
            match stmt {
                IrStmt::Assign { dst, expr, .. } => {
                    record(dst, &mut referenced_order, &mut referenced_set);
                    if !matches!(expr, IrExpr::StrLit { .. }) {
                        non_str_assigned.insert(dst.clone());
                    }
                    if matches!(
                        expr,
                        IrExpr::StrLit { .. } | IrExpr::AddrOf(_) | IrExpr::Symbol { .. }
                    ) {
                        used_in_bitwise_or_index.insert(dst.clone());
                    }
                    if let Some(ty) = infer_expr_type(expr) {
                        inferred_types.entry(dst.clone()).or_insert(ty);
                    }
                    collect_int_constrained_vars(expr, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                    if matches!(expr, IrExpr::Binary { .. } | IrExpr::Unary { .. }) {
                        used_as_int_or_arith.insert(dst.clone());
                    }
                    if let IrExpr::Binary { op, .. } = expr {
                        if matches!(*op, "&" | "|" | "^" | "<<" | ">>" | "%") {
                            used_in_bitwise_or_index.insert(dst.clone());
                        }
                    } else if matches!(expr, IrExpr::Unary { op: "~", .. }) {
                        used_in_bitwise_or_index.insert(dst.clone());
                    }
                    collect_expr_order(expr, &mut referenced_order, &mut referenced_set);
                }
                IrStmt::Store { ptr, value, .. } => {
                    collect_int_constrained_vars(ptr, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                    collect_int_constrained_vars(value, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                    collect_expr_order(ptr, &mut referenced_order, &mut referenced_set);
                    collect_expr_order(value, &mut referenced_order, &mut referenced_set);
                }
                IrStmt::StoreIndex {
                    base, index, value, ..
                } => {
                    collect_int_constrained_vars(base, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                    collect_expr_vars_set(index, &mut used_as_int_or_arith);
                    collect_expr_vars_set(index, &mut used_in_bitwise_or_index);
                    collect_int_constrained_vars(value, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                    collect_expr_order(base, &mut referenced_order, &mut referenced_set);
                    collect_expr_order(index, &mut referenced_order, &mut referenced_set);
                    collect_expr_order(value, &mut referenced_order, &mut referenced_set);
                }
                IrStmt::StoreField { base, value, .. } => {
                    collect_int_constrained_vars(value, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                    collect_expr_order(base, &mut referenced_order, &mut referenced_set);
                    collect_expr_order(value, &mut referenced_order, &mut referenced_set);
                }
                IrStmt::CallStmt {
                    result,
                    target,
                    args,
                    ..
                } => {
                    if let Some(r) = result {
                        record(r, &mut referenced_order, &mut referenced_set);
                        non_str_assigned.insert(r.clone());
                    }
                    if let CallTarget::Indirect(e) = target {
                        collect_int_constrained_vars(e, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                        collect_expr_order(e, &mut referenced_order, &mut referenced_set);
                    }
                    for a in args {
                        collect_int_constrained_vars(a, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                        collect_expr_order(a, &mut referenced_order, &mut referenced_set);
                    }
                }
                IrStmt::Return { value: Some(v), .. } => {
                    collect_int_constrained_vars(v, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
                    collect_expr_order(v, &mut referenced_order, &mut referenced_set);
                }
                _ => {}
            }
        }
        if let Some(c) = &blk.branch_cond {
            collect_int_constrained_vars(c, &mut used_as_int_or_arith, &mut used_in_bitwise_or_index);
            collect_expr_order(c, &mut referenced_order, &mut referenced_set);
        }
        if let Some(s) = &blk.switch_expr {
            collect_expr_vars_set(s, &mut used_as_int_or_arith);
            collect_expr_vars_set(s, &mut used_in_bitwise_or_index);
            collect_expr_order(s, &mut referenced_order, &mut referenced_set);
        }
    }

    // 3. Prune trailing unused params (preserve lower positional args if higher arg is used)
    let highest_used_param = func
        .params
        .iter()
        .enumerate()
        .rev()
        .find(|(_, (_, pname))| referenced_set.contains(pname))
        .map(|(idx, _)| idx + 1)
        .unwrap_or(0);
    func.params.truncate(highest_used_param);

    // 4. Prune unreferenced locals and renumber surviving `v<N>` sequentially
    let old_locals: FxHashMap<String, LocalDecl> = func
        .locals
        .drain(..)
        .map(|l| (l.name.clone(), l))
        .collect();

    let mut rename_map: FxHashMap<String, String> = FxHashMap::default();
    let mut next_v = 1usize;
    let mut new_locals = Vec::new();

    for name in &referenced_order {
        if let Some(mut decl) = old_locals.get(name).cloned() {
            // Downgrade any `float`/`double` local used in bitwise/shift/mod/index ops to integer!
            if matches!(decl.ty.as_str(), "float" | "double")
                && used_in_bitwise_or_index.contains(name)
            {
                decl.ty = if decl.ty == "float" {
                    "int".to_string()
                } else {
                    "__int64".to_string()
                };
            }
            if let Some(inferred) = inferred_types.get(name) {
                let allow = if inferred == "const char *" {
                    !used_as_int_or_arith.contains(name) && !non_str_assigned.contains(name)
                } else if inferred == "double" || inferred == "float" {
                    !used_in_bitwise_or_index.contains(name) && !used_as_int_or_arith.contains(name)
                } else {
                    true
                };
                if allow && matches!(decl.ty.as_str(), "int" | "__int64") {
                    decl.ty = inferred.clone();
                }
            }
            let is_auto_v = decl.name.starts_with('v')
                && decl.name[1..].chars().all(|c| c.is_ascii_digit());
            if is_auto_v {
                let fresh = format!("v{next_v}");
                next_v += 1;
                if fresh != decl.name {
                    rename_map.insert(decl.name.clone(), fresh.clone());
                    decl.name = fresh;
                }
            }
            new_locals.push(decl);
        }
    }

    func.locals = new_locals;

    if !rename_map.is_empty() {
        for blk in &mut func.blocks {
            for stmt in &mut blk.stmts {
                rename_stmt(stmt, &rename_map);
            }
            if let Some(c) = &mut blk.branch_cond {
                rename_expr(c, &rename_map);
            }
            if let Some(s) = &mut blk.switch_expr {
                rename_expr(s, &rename_map);
            }
        }
    }
}

fn collect_int_constrained_vars(
    expr: &IrExpr,
    out_arith: &mut FxHashSet<String>,
    out_bitwise: &mut FxHashSet<String>,
) {
    match expr {
        IrExpr::Binary { op, lhs, rhs } => {
            if matches!(*op, "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>") {
                if let IrExpr::Var(v) = lhs.as_ref() {
                    out_arith.insert(v.clone());
                }
                if let IrExpr::Var(v) = rhs.as_ref() {
                    out_arith.insert(v.clone());
                }
            }
            if matches!(*op, "%" | "&" | "|" | "^" | "<<" | ">>") {
                if let IrExpr::Var(v) = lhs.as_ref() {
                    out_bitwise.insert(v.clone());
                }
                if let IrExpr::Var(v) = rhs.as_ref() {
                    out_bitwise.insert(v.clone());
                }
            }
            collect_int_constrained_vars(lhs, out_arith, out_bitwise);
            collect_int_constrained_vars(rhs, out_arith, out_bitwise);
        }
        IrExpr::Unary { op, expr: ptr } => {
            if *op == "~" {
                if let IrExpr::Var(v) = ptr.as_ref() {
                    out_bitwise.insert(v.clone());
                }
            }
            collect_int_constrained_vars(ptr, out_arith, out_bitwise);
        }
        IrExpr::Index { base, index, .. } => {
            collect_expr_vars_set(index, out_arith);
            collect_expr_vars_set(index, out_bitwise);
            collect_int_constrained_vars(base, out_arith, out_bitwise);
        }
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => {
            collect_int_constrained_vars(ptr, out_arith, out_bitwise)
        }
        IrExpr::HighMul { lhs, rhs, .. } => {
            collect_expr_vars_set(lhs, out_arith);
            collect_expr_vars_set(rhs, out_arith);
            collect_expr_vars_set(lhs, out_bitwise);
            collect_expr_vars_set(rhs, out_bitwise);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            collect_int_constrained_vars(cond, out_arith, out_bitwise);
            collect_int_constrained_vars(then_e, out_arith, out_bitwise);
            collect_int_constrained_vars(else_e, out_arith, out_bitwise);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                collect_int_constrained_vars(e, out_arith, out_bitwise);
            }
            for a in args {
                collect_int_constrained_vars(a, out_arith, out_bitwise);
            }
        }
        _ => {}
    }
}

fn infer_expr_type(expr: &IrExpr) -> Option<String> {
    match expr {
        IrExpr::StrLit { .. } => Some("const char *".to_string()),
        IrExpr::UImm32(_) => Some("unsigned int".to_string()),
        IrExpr::UImm(_) => Some("uint64_t".to_string()),
        IrExpr::FloatImm(_) => Some("double".to_string()),
        IrExpr::Deref { size: 1, signed: false, .. } => Some("unsigned char".to_string()),
        IrExpr::Deref { size: 1, signed: true, .. } => Some("char".to_string()),
        IrExpr::Deref { size: 2, signed: false, .. } => Some("unsigned short".to_string()),
        IrExpr::Deref { size: 2, signed: true, .. } => Some("short".to_string()),
        _ => None,
    }
}

fn collect_expr_order(expr: &IrExpr, order: &mut Vec<String>, set: &mut FxHashSet<String>) {
    match expr {
        IrExpr::Var(v) => {
            if set.insert(v.clone()) {
                order.push(v.clone());
            }
        }
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => collect_expr_order(ptr, order, set),
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            collect_expr_order(base, order, set);
            collect_expr_order(index, order, set);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            collect_expr_order(cond, order, set);
            collect_expr_order(then_e, order, set);
            collect_expr_order(else_e, order, set);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                collect_expr_order(e, order, set);
            }
            for a in args {
                collect_expr_order(a, order, set);
            }
        }
        _ => {}
    }
}

fn rename_expr(expr: &mut IrExpr, map: &FxHashMap<String, String>) {
    match expr {
        IrExpr::Var(v) => {
            if let Some(n) = map.get(v) {
                *v = n.clone();
            }
        }
        IrExpr::Deref { ptr, .. }
        | IrExpr::AddrOf(ptr)
        | IrExpr::Unary { expr: ptr, .. }
        | IrExpr::Cast { expr: ptr, .. }
        | IrExpr::FieldAccess { base: ptr, .. } => rename_expr(ptr, map),
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            rename_expr(base, map);
            rename_expr(index, map);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            rename_expr(cond, map);
            rename_expr(then_e, map);
            rename_expr(else_e, map);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                rename_expr(e, map);
            }
            for a in args {
                rename_expr(a, map);
            }
        }
        _ => {}
    }
}

fn rename_stmt(stmt: &mut IrStmt, map: &FxHashMap<String, String>) {
    match stmt {
        IrStmt::Assign { dst, expr, .. } => {
            if let Some(n) = map.get(dst) {
                *dst = n.clone();
            }
            rename_expr(expr, map);
        }
        IrStmt::Store { ptr, value, .. } => {
            rename_expr(ptr, map);
            rename_expr(value, map);
        }
        IrStmt::StoreIndex {
            base, index, value, ..
        } => {
            rename_expr(base, map);
            rename_expr(index, map);
            rename_expr(value, map);
        }
        IrStmt::StoreField { base, value, .. } => {
            rename_expr(base, map);
            rename_expr(value, map);
        }
        IrStmt::CallStmt {
            result,
            target,
            args,
            ..
        } => {
            if let Some(r) = result {
                if let Some(n) = map.get(r) {
                    *r = n.clone();
                }
            }
            if let CallTarget::Indirect(e) = target {
                rename_expr(e, map);
            }
            for a in args {
                rename_expr(a, map);
            }
        }
        IrStmt::Return { value: Some(v), .. } => rename_expr(v, map),
        IrStmt::CondJump { cond, .. } => rename_expr(cond, map),
        _ => {}
    }
}

/// Apply user-defined function prototypes, variable types (`Y`), TypeDb struct field recovery,
/// and user variable renames (`N`) cleanly after IR optimization.
pub fn apply_annotations_and_types(
    func: &mut LiftedFunction,
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
) {
    // 1. User or analyzer function prototype
    let proto_str = annotations
        .func_prototypes
        .get(&func.va)
        .cloned()
        .or_else(|| {
            analysis
                .function_at(func.va)
                .and_then(|f| f.prototype.clone())
        });

    if let Some(proto_src) = proto_str {
        if let Ok(parsed) = parse_function_prototype(&proto_src) {
            if !parsed.ret_type.is_empty() {
                func.return_type = parsed.ret_type;
            }
            if !parsed.name.is_empty() && !annotations.renames.contains_key(&func.va) {
                func.name = parsed.name;
            }
            if let Some(ref cc) = parsed.calling_conv {
                match cc.to_ascii_lowercase().as_str() {
                    "__fastcall" | "fastcall" => {
                        if matches!(func.abi, AbiConv::X86Cdecl | AbiConv::X86Stdcall) {
                            func.abi = AbiConv::X86Fastcall;
                        }
                    }
                    "__stdcall" | "stdcall" => func.abi = AbiConv::X86Stdcall,
                    "__cdecl" | "cdecl" => func.abi = AbiConv::X86Cdecl,
                    _ => {}
                }
            }
            if !parsed.params.is_empty() {
                let mut param_renames: FxHashMap<String, String> = FxHashMap::default();
                let mut new_params = Vec::with_capacity(parsed.params.len());
                for (i, fp) in parsed.params.iter().enumerate() {
                    let old_name = func
                        .params
                        .get(i)
                        .map(|(_, n)| n.clone())
                        .unwrap_or_else(|| format!("a{}", i + 1));
                    let new_name = if fp.name.is_empty() {
                        old_name.clone()
                    } else {
                        fp.name.clone()
                    };
                    if new_name != old_name {
                        param_renames.insert(old_name, new_name.clone());
                    }
                    new_params.push((fp.type_name.clone(), new_name));
                }
                func.params = new_params;
                if !param_renames.is_empty() {
                    for blk in &mut func.blocks {
                        for stmt in &mut blk.stmts {
                            rename_stmt(stmt, &param_renames);
                        }
                        if let Some(c) = &mut blk.branch_cond {
                            rename_expr(c, &param_renames);
                        }
                        if let Some(s) = &mut blk.switch_expr {
                            rename_expr(s, &param_renames);
                        }
                    }
                }
            }
        }
    }

    // 2. Apply user variable types (`Y`) to params and locals
    if let Some(vtypes) = annotations.var_types.get(&func.va) {
        for (ty, pname) in &mut func.params {
            if let Some(new_ty) = vtypes.get(pname) {
                *ty = new_ty.clone();
            }
        }
        for local in &mut func.locals {
            if let Some(new_ty) = vtypes.get(&local.name).or_else(|| vtypes.get(&local.orig_name)) {
                local.ty = new_ty.clone();
            }
        }
    }

    // 3. Build variable -> struct-pointer-target map from user/default TypeDb and recover `ptr->field`!
    let mut struct_ptr_vars: FxHashMap<String, String> = FxHashMap::default();
    for (ty, pname) in &func.params {
        if let Some(sname) = extract_struct_ptr_target(ty, &annotations.types_db, &analysis.default_types) {
            struct_ptr_vars.insert(pname.clone(), sname);
        }
    }
    for local in &func.locals {
        if let Some(sname) = extract_struct_ptr_target(&local.ty, &annotations.types_db, &analysis.default_types) {
            struct_ptr_vars.insert(local.name.clone(), sname);
        }
    }
    if !struct_ptr_vars.is_empty() {
        for blk in &mut func.blocks {
            for stmt in &mut blk.stmts {
                apply_struct_fields_stmt(stmt, &struct_ptr_vars, &annotations.types_db, &analysis.default_types);
            }
            if let Some(c) = &mut blk.branch_cond {
                apply_struct_fields_expr(c, &struct_ptr_vars, &annotations.types_db, &analysis.default_types);
            }
            if let Some(s) = &mut blk.switch_expr {
                apply_struct_fields_expr(s, &struct_ptr_vars, &annotations.types_db, &analysis.default_types);
            }
        }
    }

    // 4. Apply user variable renames (`N`) across params, locals, and IR body
    if let Some(vrenames) = annotations.var_renames.get(&func.va) {
        if !vrenames.is_empty() {
            let mut active_map: FxHashMap<String, String> = FxHashMap::default();
            for (_, pname) in &mut func.params {
                if let Some(new_name) = vrenames.get(pname.as_str()) {
                    let clean = new_name.trim();
                    if !clean.is_empty() && clean != pname.as_str() {
                        active_map.insert(pname.clone(), clean.to_string());
                        *pname = clean.to_string();
                    }
                }
            }
            for local in &mut func.locals {
                let target = vrenames
                    .get(&local.name)
                    .or_else(|| vrenames.get(&local.orig_name));
                if let Some(new_name) = target {
                    let clean = new_name.trim();
                    if !clean.is_empty() && clean != local.name.as_str() {
                        active_map.insert(local.name.clone(), clean.to_string());
                        local.name = clean.to_string();
                    }
                }
            }
            if !active_map.is_empty() {
                for blk in &mut func.blocks {
                    for stmt in &mut blk.stmts {
                        rename_stmt(stmt, &active_map);
                    }
                    if let Some(c) = &mut blk.branch_cond {
                        rename_expr(c, &active_map);
                    }
                    if let Some(s) = &mut blk.switch_expr {
                        rename_expr(s, &active_map);
                    }
                }
            }
        }
    }
}

fn extract_struct_ptr_target(c_type: &str, user_db: &TypeDb, default_db: &TypeDb) -> Option<String> {
    let t = c_type.trim();
    let base = t.strip_suffix('*')?.trim();
    let base = base
        .strip_prefix("const ")
        .unwrap_or(base)
        .strip_prefix("struct ")
        .unwrap_or(base)
        .trim();
    if base.is_empty() {
        return None;
    }
    if user_db.get(base).is_some() || default_db.get(base).is_some() {
        Some(base.to_string())
    } else {
        None
    }
}

fn resolve_struct_field(
    struct_name: &str,
    offset: u32,
    user_db: &TypeDb,
    default_db: &TypeDb,
) -> Option<String> {
    user_db
        .resolve_field_path(struct_name, offset)
        .or_else(|| default_db.resolve_field_path(struct_name, offset))
        .map(|(path, _ty)| path)
}

fn match_base_plus_offset(ptr: &IrExpr) -> Option<(String, u32)> {
    match ptr {
        IrExpr::Var(v) => Some((v.clone(), 0)),
        IrExpr::Binary { op: "+", lhs, rhs } => {
            if let (IrExpr::Var(v), Some(off)) = (lhs.as_ref(), expr_const_i64(rhs)) {
                if off >= 0 && off <= 0x10000 {
                    return Some((v.clone(), off as u32));
                }
            }
            None
        }
        _ => None,
    }
}

fn apply_struct_fields_expr(
    expr: &mut IrExpr,
    struct_ptrs: &FxHashMap<String, String>,
    user_db: &TypeDb,
    default_db: &TypeDb,
) {
    match expr {
        IrExpr::Deref { ptr, size, .. } => {
            apply_struct_fields_expr(ptr, struct_ptrs, user_db, default_db);
            if let Some((var, off)) = match_base_plus_offset(ptr) {
                if let Some(sname) = struct_ptrs.get(&var) {
                    if let Some(field_path) = resolve_struct_field(sname, off, user_db, default_db) {
                        let sz = *size;
                        *expr = IrExpr::FieldAccess {
                            base: Box::new(IrExpr::Var(var)),
                            offset: off as i64,
                            field_name: field_path,
                            is_ptr: true,
                            size: sz,
                        };
                    }
                }
            }
        }
        IrExpr::AddrOf(inner) | IrExpr::Unary { expr: inner, .. } | IrExpr::Cast { expr: inner, .. } => {
            apply_struct_fields_expr(inner, struct_ptrs, user_db, default_db);
        }
        IrExpr::Index { base, index, .. }
        | IrExpr::Binary { lhs: base, rhs: index, .. }
        | IrExpr::HighMul { lhs: base, rhs: index, .. } => {
            apply_struct_fields_expr(base, struct_ptrs, user_db, default_db);
            apply_struct_fields_expr(index, struct_ptrs, user_db, default_db);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            apply_struct_fields_expr(cond, struct_ptrs, user_db, default_db);
            apply_struct_fields_expr(then_e, struct_ptrs, user_db, default_db);
            apply_struct_fields_expr(else_e, struct_ptrs, user_db, default_db);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                apply_struct_fields_expr(e, struct_ptrs, user_db, default_db);
            }
            for a in args {
                apply_struct_fields_expr(a, struct_ptrs, user_db, default_db);
            }
        }
        _ => {}
    }
}

fn apply_struct_fields_stmt(
    stmt: &mut IrStmt,
    struct_ptrs: &FxHashMap<String, String>,
    user_db: &TypeDb,
    default_db: &TypeDb,
) {
    match stmt {
        IrStmt::Assign { expr, .. } => {
            apply_struct_fields_expr(expr, struct_ptrs, user_db, default_db);
        }
        IrStmt::Store {
            va,
            source_vas,
            ptr,
            value,
            comment,
            ..
        } => {
            apply_struct_fields_expr(ptr, struct_ptrs, user_db, default_db);
            apply_struct_fields_expr(value, struct_ptrs, user_db, default_db);
            if let Some((var, off)) = match_base_plus_offset(ptr) {
                if let Some(sname) = struct_ptrs.get(&var) {
                    if let Some(field_path) = resolve_struct_field(sname, off, user_db, default_db) {
                        *stmt = IrStmt::StoreField {
                            va: *va,
                            source_vas: source_vas.clone(),
                            base: IrExpr::Var(var),
                            offset: off as i64,
                            field_name: field_path,
                            is_ptr: true,
                            value: value.clone(),
                            comment: comment.clone(),
                        };
                    }
                }
            }
        }
        IrStmt::StoreIndex {
            base, index, value, ..
        } => {
            apply_struct_fields_expr(base, struct_ptrs, user_db, default_db);
            apply_struct_fields_expr(index, struct_ptrs, user_db, default_db);
            apply_struct_fields_expr(value, struct_ptrs, user_db, default_db);
        }
        IrStmt::StoreField { base, value, .. } => {
            apply_struct_fields_expr(base, struct_ptrs, user_db, default_db);
            apply_struct_fields_expr(value, struct_ptrs, user_db, default_db);
        }
        IrStmt::CallStmt { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                apply_struct_fields_expr(e, struct_ptrs, user_db, default_db);
            }
            for a in args {
                apply_struct_fields_expr(a, struct_ptrs, user_db, default_db);
            }
        }
        IrStmt::Return { value: Some(v), .. } => {
            apply_struct_fields_expr(v, struct_ptrs, user_db, default_db);
        }
        IrStmt::CondJump { cond, .. } => {
            apply_struct_fields_expr(cond, struct_ptrs, user_db, default_db);
        }
        _ => {}
    }
}
