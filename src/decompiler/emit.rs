use crate::core::types::{AnalysisResult, ProjectAnnotations, SymbolKind};
use crate::decompiler::ir::{AbiConv, CallTarget, IrExpr, IrStmt, LiftedFunction};
use crate::decompiler::structurer::StmtNode;
use crate::decompiler::{
    format_c_string_literal, sanitize_c_ident, DecompiledFunction, DecompiledLine,
    DecompiledToken, DecompiledTokenKind, DecompiledVarInfo,
};
use rustc_hash::{FxHashMap, FxHashSet};

struct EmitCtx<'a> {
    is_void: bool,
    ret_is_ptr: bool,
    cc_kw: &'a str,
    arity_map: Option<&'a FxHashMap<u64, usize>>,
    annotations: &'a ProjectAnnotations,
    ptr_vars: FxHashSet<&'a str>,
}

fn is_ptr_type_str(ty: &str) -> bool {
    ty.trim_end().ends_with('*')
}

fn is_ptr_like_expr(expr: &IrExpr, ptr_vars: &FxHashSet<&str>) -> bool {
    match expr {
        IrExpr::Symbol { .. } | IrExpr::StrLit { .. } | IrExpr::AddrOf(_) => true,
        IrExpr::Var(v) => ptr_vars.contains(v.as_str()),
        IrExpr::Cast { ty, .. } => is_ptr_type_str(ty),
        IrExpr::Deref { ptr, .. } => {
            if let IrExpr::AddrOf(inner) = ptr.as_ref() {
                matches!(inner.as_ref(), IrExpr::Symbol { .. } | IrExpr::Var(_))
                    && is_ptr_like_expr(inner, ptr_vars)
            } else {
                false
            }
        }
        IrExpr::Ternary { then_e, else_e, .. } => {
            matches!(then_e.as_ref(), IrExpr::StrLit { .. })
                && matches!(else_e.as_ref(), IrExpr::StrLit { .. })
        }
        _ => false,
    }
}

fn callee_param_is_ptr(annotations: &ProjectAnnotations, callee_va: u64, param_idx: usize) -> bool {
    if let Some(proto_str) = annotations.func_prototypes.get(&callee_va) {
        if let Ok(proto) = crate::core::types_db::parse_function_prototype(proto_str) {
            if let Some(p) = proto.params.get(param_idx) {
                return is_ptr_type_str(&p.type_name);
            }
        }
    }
    let default_name = format!("a{}", param_idx + 1);
    if let Some(vt_map) = annotations.var_types.get(&callee_va) {
        if let Some(ty) = vt_map.get(&default_name) {
            return is_ptr_type_str(ty);
        }
        if let Some(renamed) = annotations
            .var_renames
            .get(&callee_va)
            .and_then(|m| m.get(&default_name))
        {
            if let Some(ty) = vt_map.get(renamed) {
                return is_ptr_type_str(ty);
            }
        }
    }
    false
}

struct LineEmitter {
    lines: Vec<DecompiledLine>,
    /// 0-based first line index per VA (matches UI `uniform_list` indexing directly!)
    va_to_line: FxHashMap<u64, usize>,
    /// 0-based list of all C lines backed by each instruction VA
    va_to_lines: FxHashMap<u64, Vec<usize>>,
    /// Indexed by 0-based line index -> all backing instruction VAs
    line_to_vas: Vec<Vec<u64>>,
    emitted_labels: FxHashSet<usize>,
    emitted_gotos: Vec<usize>,
}

impl LineEmitter {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            va_to_line: FxHashMap::default(),
            va_to_lines: FxHashMap::default(),
            line_to_vas: Vec::new(),
            emitted_labels: FxHashSet::default(),
            emitted_gotos: Vec::new(),
        }
    }

    fn push_line(&mut self, source_vas: Vec<u64>, indent: u8, tokens: Vec<DecompiledToken>) {
        let line_idx = self.lines.len();
        let line_no = line_idx + 1;
        let source_va = source_vas.first().copied();

        let mut plain = String::with_capacity(indent as usize * 2 + 48);
        for _ in 0..indent {
            plain.push_str("  ");
        }
        for t in &tokens {
            plain.push_str(&t.text);
        }

        // Deduplicate backing VAs while preserving order
        let mut uniq_vas = Vec::with_capacity(source_vas.len());
        for va in source_vas {
            if !uniq_vas.contains(&va) {
                uniq_vas.push(va);
                self.va_to_line.entry(va).or_insert(line_idx);
                let list = self.va_to_lines.entry(va).or_default();
                if !list.contains(&line_idx) {
                    list.push(line_idx);
                }
            }
        }

        self.line_to_vas.push(uniq_vas.clone());
        self.lines.push(DecompiledLine {
            line_no,
            source_va,
            source_vas: uniq_vas,
            indent,
            tokens,
            plain,
        });
    }
}

pub fn format_signature(func: &LiftedFunction) -> String {
    let mut sig = String::new();
    sig.push_str(&func.return_type);
    sig.push(' ');
    let cc_kw = func.abi.c_qualifier(func.format);
    if !cc_kw.is_empty() && !func.params.is_empty() {
        sig.push_str(cc_kw);
        sig.push(' ');
    }
    if func.is_noreturn {
        sig.push_str("__noreturn ");
    }
    sig.push_str(&sanitize_c_ident(&func.name));
    sig.push('(');
    for (i, (ty, pname)) in func.params.iter().enumerate() {
        if i > 0 {
            sig.push_str(", ");
        }
        sig.push_str(ty);
        if !ty.ends_with('*') {
            sig.push(' ');
        }
        sig.push_str(pname);
    }
    sig.push(')');
    sig
}

pub fn emit_function(
    analysis: &AnalysisResult,
    func: &LiftedFunction,
    body: &StmtNode,
    annotations: &ProjectAnnotations,
) -> DecompiledFunction {
    emit_function_with_arity(analysis, func, body, annotations, None)
}

pub fn emit_function_with_arity(
    _analysis: &AnalysisResult,
    func: &LiftedFunction,
    body: &StmtNode,
    annotations: &ProjectAnnotations,
    arity_map: Option<&FxHashMap<u64, usize>>,
) -> DecompiledFunction {
    let mut em = LineEmitter::new();
    let signature = format_signature(func);
    let cc_kw = func.abi.c_qualifier(func.format);

    // Anterior comments
    if let Some(ac) = annotations.anterior_comments.get(&func.va) {
        for cline in ac.lines() {
            em.push_line(
                vec![func.va],
                0,
                vec![DecompiledToken::new(
                    format!("// {cline}"),
                    DecompiledTokenKind::Comment,
                    None,
                )],
            );
        }
    }
    if let Some(c) = annotations.comments.get(&func.va) {
        em.push_line(
            vec![func.va],
            0,
            vec![DecompiledToken::new(
                format!("// {c}"),
                DecompiledTokenKind::Comment,
                None,
            )],
        );
    }

    // Signature line
    let mut sig_tokens = Vec::new();
    sig_tokens.push(DecompiledToken::type_tok(&func.return_type));
    sig_tokens.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
    if !cc_kw.is_empty() && !func.params.is_empty() {
        sig_tokens.push(DecompiledToken::new(
            format!("{cc_kw} "),
            DecompiledTokenKind::Keyword,
            None,
        ));
    }
    if func.is_noreturn {
        sig_tokens.push(DecompiledToken::new(
            "__noreturn ",
            DecompiledTokenKind::Keyword,
            None,
        ));
    }
    sig_tokens.push(DecompiledToken::new(
        sanitize_c_ident(&func.name),
        DecompiledTokenKind::FunctionName,
        Some(func.va),
    ));
    sig_tokens.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
    for (i, (ty, pname)) in func.params.iter().enumerate() {
        if i > 0 {
            sig_tokens.push(DecompiledToken::new(", ", DecompiledTokenKind::Punctuation, None));
        }
        sig_tokens.push(DecompiledToken::type_tok(ty));
        if !ty.ends_with('*') {
            sig_tokens.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
        }
        sig_tokens.push(DecompiledToken::var_tok(pname));
    }
    sig_tokens.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
    em.push_line(vec![func.va], 0, sig_tokens);

    em.push_line(
        Vec::new(),
        0,
        vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
    );

    // Local declarations (only surviving referenced locals)
    for local in &func.locals {
        let mut toks = vec![DecompiledToken::type_tok(&local.ty)];
        if !local.ty.ends_with('*') {
            toks.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
        }
        toks.push(DecompiledToken::var_tok(&local.name));
        toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
        if let Some(c) = &local.comment {
            toks.push(DecompiledToken::new(
                format!(" // {c}"),
                DecompiledTokenKind::Comment,
                None,
            ));
        }
        em.push_line(Vec::new(), 1, toks);
    }
    if !func.locals.is_empty() {
        em.push_line(Vec::new(), 0, Vec::new());
    }

    let mut has_stmts = false;
    let is_void = func.return_type == "void";
    let ret_is_ptr = is_ptr_type_str(&func.return_type);
    let mut ptr_vars: FxHashSet<&str> = FxHashSet::default();
    for (ty, pname) in &func.params {
        if is_ptr_type_str(ty) {
            ptr_vars.insert(pname.as_str());
        }
    }
    for local in &func.locals {
        if is_ptr_type_str(&local.ty) {
            ptr_vars.insert(local.name.as_str());
        }
    }
    let ctx = EmitCtx {
        is_void,
        ret_is_ptr,
        cc_kw,
        arity_map,
        annotations,
        ptr_vars,
    };
    emit_stmt_node(&mut em, body, 1, &ctx, &mut has_stmts, 0);

    // Guarantee every emitted `goto LABEL_id` has a defined target label (100% valid C even on depth-capped CFGs)
    let missing_labels: Vec<usize> = em
        .emitted_gotos
        .iter()
        .copied()
        .filter(|id| !em.emitted_labels.contains(id))
        .collect();
    for id in missing_labels {
        if em.emitted_labels.insert(id) {
            has_stmts = true;
            em.push_line(
                Vec::new(),
                0,
                vec![
                    DecompiledToken::new(format!("LABEL_{id}"), DecompiledTokenKind::Label, None),
                    DecompiledToken::new(": ;", DecompiledTokenKind::Punctuation, None),
                ],
            );
        }
    }

    if !has_stmts {
        // Emit valid return for both void and non-void signatures (GCC 14/15 -Wreturn-mismatch)
        let toks = if is_void {
            vec![
                DecompiledToken::new("return", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
            ]
        } else {
            vec![
                DecompiledToken::new("return", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None),
                DecompiledToken::new("0", DecompiledTokenKind::Number, None),
                DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
            ]
        };
        em.push_line(vec![func.va], 1, toks);
    }

    em.push_line(
        Vec::new(),
        0,
        vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
    );

    // Build variable inventory for UI `N` rename / `Y` retype / Inspector
    let mut local_vars = Vec::with_capacity(func.params.len() + func.locals.len());
    for (i, (ty, pname)) in func.params.iter().enumerate() {
        let storage = func
            .abi
            .param_regs()
            .get(i)
            .map(|r| r.to_string())
            .or_else(|| Some(format!("arg_{i}")));
        local_vars.push(DecompiledVarInfo {
            name: pname.clone(),
            orig_name: format!("a{}", i + 1),
            ty: ty.clone(),
            storage,
            stack_offset: None,
            is_param: true,
        });
    }
    for l in &func.locals {
        local_vars.push(DecompiledVarInfo {
            name: l.name.clone(),
            orig_name: l.orig_name.clone(),
            ty: l.ty.clone(),
            storage: l.comment.clone(),
            stack_offset: l.stack_offset,
            is_param: false,
        });
    }

    DecompiledFunction {
        va: func.va,
        name: func.name.clone(),
        signature,
        calling_convention: func.abi.display_name().to_string(),
        lines: em.lines,
        va_to_line: em.va_to_line,
        va_to_lines: em.va_to_lines,
        line_to_vas: em.line_to_vas,
        local_vars,
        warnings: func.warnings.clone(),
    }
}

fn emit_stmt_node(
    em: &mut LineEmitter,
    node: &StmtNode,
    indent: u8,
    ctx: &EmitCtx<'_>,
    has_stmts: &mut bool,
    depth: usize,
) {
    if depth >= 96 {
        return;
    }
    match node {
        StmtNode::Seq(items) => {
            for item in items {
                emit_stmt_node(em, item, indent, ctx, has_stmts, depth + 1);
            }
        }
        StmtNode::Label(id) => {
            if em.emitted_labels.insert(*id) {
                *has_stmts = true;
                // Always emit `;` after label so trailing labels before `}` are 100% valid C89/C99/C11!
                em.push_line(
                    Vec::new(),
                    0,
                    vec![
                        DecompiledToken::new(format!("LABEL_{id}"), DecompiledTokenKind::Label, None),
                        DecompiledToken::new(": ;", DecompiledTokenKind::Punctuation, None),
                    ],
                );
            }
        }
        StmtNode::Goto(id, va) => {
            *has_stmts = true;
            em.emitted_gotos.push(*id);
            em.push_line(
                va.into_iter().copied().collect(),
                indent,
                vec![
                    DecompiledToken::new("goto ", DecompiledTokenKind::Keyword, None),
                    DecompiledToken::new(format!("LABEL_{id}"), DecompiledTokenKind::Label, None),
                    DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
                ],
            );
        }
        StmtNode::Break(va) => {
            *has_stmts = true;
            em.push_line(
                va.into_iter().copied().collect(),
                indent,
                vec![
                    DecompiledToken::new("break", DecompiledTokenKind::Keyword, None),
                    DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
                ],
            );
        }
        StmtNode::Continue(va) => {
            *has_stmts = true;
            em.push_line(
                va.into_iter().copied().collect(),
                indent,
                vec![
                    DecompiledToken::new("continue", DecompiledTokenKind::Keyword, None),
                    DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
                ],
            );
        }
        StmtNode::BlockStmts { stmts, .. } => {
            for stmt in stmts {
                emit_ir_stmt(em, stmt, indent, ctx, has_stmts);
            }
        }
        StmtNode::If {
            cond,
            cond_vas,
            then_branch,
            else_branch,
        } => {
            *has_stmts = true;
            emit_if_chain_iter(
                em,
                cond,
                cond_vas,
                then_branch,
                else_branch.as_deref(),
                indent,
                ctx,
                has_stmts,
                depth,
            );
        }
        StmtNode::While {
            cond,
            cond_vas,
            body,
        } => {
            *has_stmts = true;
            let mut toks = vec![
                DecompiledToken::new("while", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(cond, ctx, &mut toks);
            toks.push(DecompiledToken::new(" )", DecompiledTokenKind::Punctuation, None));
            em.push_line(cond_vas.clone(), indent, toks);
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
            );
            emit_stmt_node(em, body, indent.saturating_add(1), ctx, has_stmts, depth + 1);
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
            );
        }
        StmtNode::DoWhile {
            body,
            cond,
            cond_vas,
        } => {
            *has_stmts = true;
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("do", DecompiledTokenKind::Keyword, None)],
            );
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
            );
            emit_stmt_node(em, body, indent.saturating_add(1), ctx, has_stmts, depth + 1);
            let mut toks = vec![
                DecompiledToken::new("} ", DecompiledTokenKind::Punctuation, None),
                DecompiledToken::new("while", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(cond, ctx, &mut toks);
            toks.push(DecompiledToken::new(" );", DecompiledTokenKind::Punctuation, None));
            em.push_line(cond_vas.clone(), indent, toks);
        }
        StmtNode::For {
            init,
            cond,
            cond_vas,
            step,
            body,
        } => {
            *has_stmts = true;
            let mut vas = init.all_vas();
            for &v in cond_vas {
                if !vas.contains(&v) {
                    vas.push(v);
                }
            }
            let mut toks = vec![
                DecompiledToken::new("for", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None),
            ];
            emit_inline_assign_tokens(init, ctx, &mut toks);
            toks.push(DecompiledToken::new("; ", DecompiledTokenKind::Punctuation, None));
            emit_expr_tokens(cond, ctx, &mut toks);
            toks.push(DecompiledToken::new("; ", DecompiledTokenKind::Punctuation, None));
            emit_inline_step_tokens(step, ctx, &mut toks);
            toks.push(DecompiledToken::new(" )", DecompiledTokenKind::Punctuation, None));
            em.push_line(vas, indent, toks);
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
            );
            emit_stmt_node(em, body, indent.saturating_add(1), ctx, has_stmts, depth + 1);
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
            );
        }
        StmtNode::Switch {
            expr,
            cond_vas,
            cases,
            default_branch,
        } => {
            *has_stmts = true;
            let mut toks = vec![
                DecompiledToken::new("switch", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None),
            ];
            emit_as_int_if_ptr_like(expr, ctx, &mut toks, 0);
            toks.push(DecompiledToken::new(" )", DecompiledTokenKind::Punctuation, None));
            em.push_line(cond_vas.clone(), indent, toks);
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
            );
            for (vals, case_body) in cases {
                for &v in vals {
                    em.push_line(
                        Vec::new(),
                        indent.saturating_add(1),
                        vec![
                            DecompiledToken::new("case ", DecompiledTokenKind::Keyword, None),
                            DecompiledToken::new(format_i64_imm(v), DecompiledTokenKind::Number, None),
                            DecompiledToken::new(":", DecompiledTokenKind::Punctuation, None),
                        ],
                    );
                }
                emit_stmt_node(em, case_body, indent.saturating_add(2), ctx, has_stmts, depth + 1);
                em.push_line(
                    Vec::new(),
                    indent.saturating_add(2),
                    vec![
                        DecompiledToken::new("break", DecompiledTokenKind::Keyword, None),
                        DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
                    ],
                );
            }
            if let Some(def) = default_branch {
                em.push_line(
                    Vec::new(),
                    indent.saturating_add(1),
                    vec![
                        DecompiledToken::new("default", DecompiledTokenKind::Keyword, None),
                        DecompiledToken::new(":", DecompiledTokenKind::Punctuation, None),
                    ],
                );
                emit_stmt_node(em, def, indent.saturating_add(2), ctx, has_stmts, depth + 1);
                em.push_line(
                    Vec::new(),
                    indent.saturating_add(2),
                    vec![
                        DecompiledToken::new("break", DecompiledTokenKind::Keyword, None),
                        DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
                    ],
                );
            }
            em.push_line(
                Vec::new(),
                indent,
                vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
            );
        }
    }
}

/// Iterative `if / else if / else` emitter — O(1) stack depth even on 1,000-branch ladders!
#[allow(clippy::too_many_arguments)]
fn emit_if_chain_iter(
    em: &mut LineEmitter,
    first_cond: &IrExpr,
    first_vas: &[u64],
    first_then: &StmtNode,
    first_else: Option<&StmtNode>,
    indent: u8,
    ctx: &EmitCtx<'_>,
    has_stmts: &mut bool,
    depth: usize,
) {
    let mut cur_cond = first_cond;
    let mut cur_vas = first_vas;
    let mut cur_then = first_then;
    let mut cur_else = first_else;
    let mut is_else_if = false;

    loop {
        let mut toks = Vec::new();
        if is_else_if {
            toks.push(DecompiledToken::new("else if", DecompiledTokenKind::Keyword, None));
        } else {
            toks.push(DecompiledToken::new("if", DecompiledTokenKind::Keyword, None));
        }
        toks.push(DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None));
        emit_expr_tokens(cur_cond, ctx, &mut toks);
        toks.push(DecompiledToken::new(" )", DecompiledTokenKind::Punctuation, None));
        em.push_line(cur_vas.to_vec(), indent, toks);
        em.push_line(
            Vec::new(),
            indent,
            vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
        );
        emit_stmt_node(
            em,
            cur_then,
            indent.saturating_add(1),
            ctx,
            has_stmts,
            depth + 1,
        );
        em.push_line(
            Vec::new(),
            indent,
            vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
        );

        match cur_else {
            Some(StmtNode::If {
                cond: c2,
                cond_vas: v2,
                then_branch: t2,
                else_branch: e2,
            }) => {
                cur_cond = c2;
                cur_vas = v2;
                cur_then = t2;
                cur_else = e2.as_deref();
                is_else_if = true;
            }
            Some(eb) => {
                em.push_line(
                    Vec::new(),
                    indent,
                    vec![DecompiledToken::new("else", DecompiledTokenKind::Keyword, None)],
                );
                em.push_line(
                    Vec::new(),
                    indent,
                    vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
                );
                emit_stmt_node(
                    em,
                    eb,
                    indent.saturating_add(1),
                    ctx,
                    has_stmts,
                    depth + 1,
                );
                em.push_line(
                    Vec::new(),
                    indent,
                    vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
                );
                break;
            }
            None => break,
        }
    }
}

fn emit_inline_assign_tokens(
    stmt: &IrStmt,
    ctx: &EmitCtx<'_>,
    toks: &mut Vec<DecompiledToken>,
) {
    if let IrStmt::Assign { dst, expr, .. } = stmt {
        toks.push(DecompiledToken::var_tok(dst));
        toks.push(DecompiledToken::new(" = ", DecompiledTokenKind::Operator, None));
        if ctx.ptr_vars.contains(dst.as_str()) {
            emit_expr_tokens(expr, ctx, toks);
        } else {
            emit_as_int_if_ptr_like(expr, ctx, toks, 0);
        }
    }
}

fn emit_inline_step_tokens(
    stmt: &IrStmt,
    ctx: &EmitCtx<'_>,
    toks: &mut Vec<DecompiledToken>,
) {
    if let IrStmt::Assign { dst, expr, .. } = stmt {
        if let IrExpr::Binary { op, lhs, rhs } = expr {
            if matches!(lhs.as_ref(), IrExpr::Var(v) if v == dst) {
                if *op == "+" && matches!(rhs.as_ref(), IrExpr::Imm(1)) {
                    toks.push(DecompiledToken::new("++", DecompiledTokenKind::Operator, None));
                    toks.push(DecompiledToken::var_tok(dst));
                    return;
                }
                if *op == "-" && matches!(rhs.as_ref(), IrExpr::Imm(1)) {
                    toks.push(DecompiledToken::new("--", DecompiledTokenKind::Operator, None));
                    toks.push(DecompiledToken::var_tok(dst));
                    return;
                }
                if matches!(*op, "+" | "-") {
                    toks.push(DecompiledToken::var_tok(dst));
                    toks.push(DecompiledToken::new(
                        format!(" {op}= "),
                        DecompiledTokenKind::Operator,
                        None,
                    ));
                    emit_as_int_if_ptr_like(rhs, ctx, toks, 0);
                    return;
                }
            }
        }
        emit_inline_assign_tokens(stmt, ctx, toks);
    }
}

fn emit_ir_stmt(
    em: &mut LineEmitter,
    stmt: &IrStmt,
    indent: u8,
    ctx: &EmitCtx<'_>,
    has_stmts: &mut bool,
) {
    let vas = stmt.all_vas();
    match stmt {
        IrStmt::Assign {
            dst,
            expr,
            comment,
            ..
        } => {
            *has_stmts = true;
            // Clean compound assignment (`x += y`, `++x`, `--x`) when `dst = dst op rhs`
            let mut toks = Vec::new();
            let mut emitted_compound = false;
            if let IrExpr::Binary { op, lhs, rhs } = expr {
                if matches!(lhs.as_ref(), IrExpr::Var(v) if v == dst) {
                    if *op == "+" && matches!(rhs.as_ref(), IrExpr::Imm(1)) {
                        toks.push(DecompiledToken::new("++", DecompiledTokenKind::Operator, None));
                        toks.push(DecompiledToken::var_tok(dst));
                        emitted_compound = true;
                    } else if *op == "-" && matches!(rhs.as_ref(), IrExpr::Imm(1)) {
                        toks.push(DecompiledToken::new("--", DecompiledTokenKind::Operator, None));
                        toks.push(DecompiledToken::var_tok(dst));
                        emitted_compound = true;
                    } else if matches!(*op, "+" | "-" | "&" | "|" | "^" | "<<" | ">>") {
                        toks.push(DecompiledToken::var_tok(dst));
                        toks.push(DecompiledToken::new(
                            format!(" {op}= "),
                            DecompiledTokenKind::Operator,
                            None,
                        ));
                        emit_as_int_if_ptr_like(rhs, ctx, &mut toks, 0);
                        emitted_compound = true;
                    }
                }
            }
            if !emitted_compound {
                toks.push(DecompiledToken::var_tok(dst));
                toks.push(DecompiledToken::new(" = ", DecompiledTokenKind::Operator, None));
                if ctx.ptr_vars.contains(dst.as_str()) {
                    emit_expr_tokens(expr, ctx, &mut toks);
                } else {
                    emit_as_int_if_ptr_like(expr, ctx, &mut toks, 0);
                }
            }
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(vas, indent, toks);
        }
        IrStmt::Store {
            ptr,
            size,
            value,
            comment,
            ..
        } => {
            *has_stmts = true;
            let cast_ty = ptr_cast_for_size(*size, false);
            let mut toks = vec![
                DecompiledToken::new("*", DecompiledTokenKind::Operator, None),
                DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None),
                DecompiledToken::type_tok(cast_ty),
                DecompiledToken::new(")(", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(ptr, ctx, &mut toks);
            toks.push(DecompiledToken::new(") = ", DecompiledTokenKind::Operator, None));
            emit_as_int_if_ptr_like(value, ctx, &mut toks, 0);
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(vas, indent, toks);
        }
        IrStmt::StoreIndex {
            base,
            index,
            elem_size,
            value,
            comment,
            ..
        } => {
            *has_stmts = true;
            let cast_ty = ptr_cast_for_size(*elem_size, false);
            let mut toks = vec![
                DecompiledToken::new("((", DecompiledTokenKind::Punctuation, None),
                DecompiledToken::type_tok(cast_ty),
                DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(base, ctx, &mut toks);
            toks.push(DecompiledToken::new(")[", DecompiledTokenKind::Punctuation, None));
            emit_as_int_if_ptr_like(index, ctx, &mut toks, 0);
            toks.push(DecompiledToken::new("] = ", DecompiledTokenKind::Operator, None));
            emit_as_int_if_ptr_like(value, ctx, &mut toks, 0);
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(vas, indent, toks);
        }
        IrStmt::StoreField {
            base,
            field_name,
            is_ptr,
            value,
            comment,
            ..
        } => {
            *has_stmts = true;
            let mut toks = Vec::new();
            emit_expr_tokens(base, ctx, &mut toks);
            toks.push(DecompiledToken::new(
                if *is_ptr { "->" } else { "." },
                DecompiledTokenKind::Operator,
                None,
            ));
            toks.push(DecompiledToken::field_tok(field_name));
            toks.push(DecompiledToken::new(" = ", DecompiledTokenKind::Operator, None));
            emit_expr_tokens(value, ctx, &mut toks);
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(vas, indent, toks);
        }
        IrStmt::CallStmt {
            result,
            target,
            args,
            comment,
            ..
        } => {
            *has_stmts = true;
            let mut toks = Vec::new();
            if let Some(res) = result {
                toks.push(DecompiledToken::var_tok(res));
                toks.push(DecompiledToken::new(" = ", DecompiledTokenKind::Operator, None));
            }
            emit_call_tokens(target, args, ctx, &mut toks);
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(vas, indent, toks);
        }
        IrStmt::Return { value, comment, .. } => {
            *has_stmts = true;
            if ctx.is_void {
                if let Some(v) = value {
                    let mut expr_toks = Vec::new();
                    emit_expr_tokens(v, ctx, &mut expr_toks);
                    expr_toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
                    em.push_line(vas.clone(), indent, expr_toks);
                }
                let mut toks = vec![
                    DecompiledToken::new("return", DecompiledTokenKind::Keyword, None),
                    DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
                ];
                if let Some(c) = comment {
                    toks.push(DecompiledToken::new(
                        format!(" // {c}"),
                        DecompiledTokenKind::Comment,
                        None,
                    ));
                }
                em.push_line(vas, indent, toks);
            } else {
                let mut toks = vec![DecompiledToken::new("return", DecompiledTokenKind::Keyword, None)];
                if let Some(v) = value {
                    toks.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
                    if ctx.ret_is_ptr {
                        emit_expr_tokens(v, ctx, &mut toks);
                    } else {
                        emit_as_int_if_ptr_like(v, ctx, &mut toks, 0);
                    }
                } else {
                    toks.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
                    toks.push(DecompiledToken::new("0", DecompiledTokenKind::Number, None));
                }
                toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
                if let Some(c) = comment {
                    toks.push(DecompiledToken::new(
                        format!(" // {c}"),
                        DecompiledTokenKind::Comment,
                        None,
                    ));
                }
                em.push_line(vas, indent, toks);
            }
        }
        IrStmt::Comment { va, text } => {
            *has_stmts = true;
            em.push_line(
                vec![*va],
                indent,
                vec![DecompiledToken::new(
                    format!("// {text}"),
                    DecompiledTokenKind::Comment,
                    None,
                )],
            );
        }
        IrStmt::CondJump { .. } | IrStmt::Jump { .. } => {}
    }
}

fn ptr_cast_for_size(size: u8, signed: bool) -> &'static str {
    match (size, signed) {
        (1, true) => "char *",
        (1, false) => "_BYTE *",
        (2, true) => "__int16 *",
        (2, false) => "_WORD *",
        (4, true) => "int *",
        (4, false) => "_DWORD *",
        (_, true) => "__int64 *",
        (_, false) => "_QWORD *",
    }
}

fn format_i64_imm(n: i64) -> String {
    if (-9..=9).contains(&n) {
        format!("{n}")
    } else if n < 0 {
        format!("-0x{:X}", n.unsigned_abs())
    } else {
        format!("0x{:X}", n as u64)
    }
}

fn fn_ptr_cast_suffix(cc_kw: &str) -> String {
    if cc_kw.is_empty() {
        " (*)(__VOID_VARARGS))".to_string()
    } else {
        format!(" (__VOID_VARARGS_CC({cc_kw}) *)(__VOID_VARARGS))")
    }
}

fn emit_call_tokens(
    target: &CallTarget,
    args: &[IrExpr],
    ctx: &EmitCtx<'_>,
    toks: &mut Vec<DecompiledToken>,
) {
    let mut fixed_callee_va: Option<u64> = None;
    match target {
        CallTarget::Direct { va, name } => {
            let expected_arity = if *va != 0 {
                ctx.arity_map.and_then(|m| m.get(va)).copied()
            } else {
                None
            };
            let needs_cast = expected_arity.is_some_and(|expected| expected != args.len());
            if expected_arity.is_some_and(|expected| expected == args.len()) {
                fixed_callee_va = Some(*va);
            }
            let target_va_opt = (*va != 0).then_some(*va);
            if needs_cast {
                toks.push(DecompiledToken::new("((", DecompiledTokenKind::Punctuation, None));
                toks.push(DecompiledToken::type_tok("__int64"));
                toks.push(DecompiledToken::new(
                    fn_ptr_cast_suffix(ctx.cc_kw),
                    DecompiledTokenKind::Punctuation,
                    None,
                ));
                toks.push(DecompiledToken::new(
                    sanitize_c_ident(name),
                    DecompiledTokenKind::FunctionName,
                    target_va_opt,
                ));
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            } else {
                toks.push(DecompiledToken::new(
                    sanitize_c_ident(name),
                    DecompiledTokenKind::FunctionName,
                    target_va_opt,
                ));
            }
        }
        CallTarget::Indirect(expr) => {
            toks.push(DecompiledToken::new("((", DecompiledTokenKind::Punctuation, None));
            toks.push(DecompiledToken::type_tok("__int64"));
            toks.push(DecompiledToken::new(
                fn_ptr_cast_suffix(ctx.cc_kw),
                DecompiledTokenKind::Punctuation,
                None,
            ));
            emit_expr_tokens(expr, ctx, toks);
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        }
    }
    toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            toks.push(DecompiledToken::new(", ", DecompiledTokenKind::Punctuation, None));
        }
        if let Some(callee_va) = fixed_callee_va {
            if !callee_param_is_ptr(ctx.annotations, callee_va, i) {
                emit_as_int_if_ptr_like(arg, ctx, toks, 0);
                continue;
            }
        }
        emit_expr_tokens(arg, ctx, toks);
    }
    toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
}

fn emit_expr_tokens(expr: &IrExpr, ctx: &EmitCtx<'_>, toks: &mut Vec<DecompiledToken>) {
    emit_expr_tokens_depth(expr, ctx, toks, 0);
}

fn emit_expr_tokens_depth(
    expr: &IrExpr,
    ctx: &EmitCtx<'_>,
    toks: &mut Vec<DecompiledToken>,
    depth: usize,
) {
    if depth >= 48 {
        toks.push(DecompiledToken::new("0", DecompiledTokenKind::Number, None));
        return;
    }
    let next_d = depth + 1;
    match expr {
        IrExpr::Var(v) => toks.push(DecompiledToken::var_tok(v)),
        IrExpr::Imm(n) => {
            toks.push(DecompiledToken::new(
                format_i64_imm(*n),
                DecompiledTokenKind::Number,
                None,
            ));
        }
        IrExpr::UImm32(n) => {
            let txt = if *n <= 9 {
                format!("{n}u")
            } else {
                format!("0x{:X}u", n)
            };
            toks.push(DecompiledToken::new(txt, DecompiledTokenKind::Number, None));
        }
        IrExpr::UImm(n) => {
            let txt = if *n <= 9 {
                format!("{n}uLL")
            } else {
                format!("0x{:X}uLL", n)
            };
            toks.push(DecompiledToken::new(txt, DecompiledTokenKind::Number, None));
        }
        IrExpr::FloatImm(f) => {
            let txt = if f.fract() == 0.0 {
                format!("{f:.1}")
            } else {
                format!("{f}")
            };
            toks.push(DecompiledToken::new(txt, DecompiledTokenKind::Number, None));
        }
        IrExpr::StrLit { va, value } => {
            toks.push(DecompiledToken::new(
                format_c_string_literal(value),
                DecompiledTokenKind::StringLit,
                Some(*va),
            ));
        }
        IrExpr::Symbol { va, name } => {
            toks.push(DecompiledToken::new(
                sanitize_c_ident(name),
                DecompiledTokenKind::SymbolRef,
                Some(*va),
            ));
        }
        IrExpr::AddrOf(inner) => {
            toks.push(DecompiledToken::new("&", DecompiledTokenKind::Operator, None));
            emit_expr_tokens_depth(inner, ctx, toks, next_d);
        }
        IrExpr::Deref { ptr, size, signed } => {
            if let IrExpr::AddrOf(inner) = ptr.as_ref() {
                if matches!(inner.as_ref(), IrExpr::Symbol { .. } | IrExpr::Var(_)) {
                    emit_expr_tokens_depth(inner, ctx, toks, next_d);
                    return;
                }
            }
            let cast_ty = ptr_cast_for_size(*size, *signed);
            toks.push(DecompiledToken::new("*(", DecompiledTokenKind::Punctuation, None));
            toks.push(DecompiledToken::type_tok(cast_ty));
            toks.push(DecompiledToken::new(")(", DecompiledTokenKind::Punctuation, None));
            emit_expr_tokens_depth(ptr, ctx, toks, next_d);
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        }
        IrExpr::Index {
            base,
            index,
            elem_size,
            signed,
        } => {
            let cast_ty = ptr_cast_for_size(*elem_size, *signed);
            toks.push(DecompiledToken::new("((", DecompiledTokenKind::Punctuation, None));
            toks.push(DecompiledToken::type_tok(cast_ty));
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            emit_expr_tokens_depth(base, ctx, toks, next_d);
            toks.push(DecompiledToken::new(")[", DecompiledTokenKind::Punctuation, None));
            emit_as_int_if_ptr_like(index, ctx, toks, next_d);
            toks.push(DecompiledToken::new("]", DecompiledTokenKind::Punctuation, None));
        }
        IrExpr::FieldAccess {
            base,
            field_name,
            is_ptr,
            ..
        } => {
            emit_expr_tokens_depth(base, ctx, toks, next_d);
            toks.push(DecompiledToken::new(
                if *is_ptr { "->" } else { "." },
                DecompiledTokenKind::Operator,
                None,
            ));
            toks.push(DecompiledToken::field_tok(field_name));
        }
        IrExpr::Unary { op, expr } => {
            let needs_int_cast =
                matches!(*op, "~" | "-") && is_ptr_like_expr(expr.as_ref(), &ctx.ptr_vars);
            let needs_parens = needs_int_cast
                || matches!(expr.as_ref(), IrExpr::Binary { .. } | IrExpr::Ternary { .. });
            toks.push(DecompiledToken::new(*op, DecompiledTokenKind::Operator, None));
            if needs_parens {
                toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            }
            if needs_int_cast {
                toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
                toks.push(DecompiledToken::type_tok("__int64"));
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            }
            emit_expr_tokens_depth(expr, ctx, toks, next_d);
            if needs_parens {
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            }
        }
        IrExpr::Binary { op, lhs, rhs } => {
            let wrap_l = matches!(lhs.as_ref(), IrExpr::Binary { op: lop, .. } if op_precedence(lop) < op_precedence(op));
            let wrap_r = matches!(rhs.as_ref(), IrExpr::Binary { op: rop, .. } if op_precedence(rop) <= op_precedence(op));
            if wrap_l {
                toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            }
            emit_as_int_if_ptr_like(lhs, ctx, toks, next_d);
            if wrap_l {
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            }
            toks.push(DecompiledToken::new(
                format!(" {op} "),
                DecompiledTokenKind::Operator,
                None,
            ));
            if wrap_r {
                toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            }
            emit_as_int_if_ptr_like(rhs, ctx, toks, next_d);
            if wrap_r {
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            }
        }
        IrExpr::Cast { ty, expr } => {
            let needs_parens = matches!(expr.as_ref(), IrExpr::Binary { .. } | IrExpr::Ternary { .. });
            toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            toks.push(DecompiledToken::type_tok(ty));
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            if needs_parens {
                toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            }
            emit_expr_tokens_depth(expr, ctx, toks, next_d);
            if needs_parens {
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            }
        }
        IrExpr::Call { target, args } => emit_call_tokens(target, args, ctx, toks),
        IrExpr::Ternary {
            cond,
            then_e,
            else_e,
        } => {
            let then_ptr = is_ptr_like_expr(then_e, &ctx.ptr_vars);
            let else_ptr = is_ptr_like_expr(else_e, &ctx.ptr_vars);
            let both_str = matches!(then_e.as_ref(), IrExpr::StrLit { .. })
                && matches!(else_e.as_ref(), IrExpr::StrLit { .. });
            let cast_branches = (then_ptr || else_ptr) && !both_str;
            emit_expr_tokens_depth(cond, ctx, toks, next_d);
            toks.push(DecompiledToken::new(" ? ", DecompiledTokenKind::Operator, None));
            if cast_branches {
                emit_as_int_if_ptr_like(then_e, ctx, toks, next_d);
            } else {
                emit_expr_tokens_depth(then_e, ctx, toks, next_d);
            }
            toks.push(DecompiledToken::new(" : ", DecompiledTokenKind::Operator, None));
            if cast_branches {
                emit_as_int_if_ptr_like(else_e, ctx, toks, next_d);
            } else {
                emit_expr_tokens_depth(else_e, ctx, toks, next_d);
            }
        }
        IrExpr::HighMul {
            lhs,
            rhs,
            signed,
            bits,
        } => {
            let helper = match (*signed, *bits) {
                (true, 64) => "__high_smul64",
                (false, 64) => "__high_umul64",
                (true, _) => "__high_smul32",
                (false, _) => "__high_umul32",
            };
            toks.push(DecompiledToken::new(
                helper,
                DecompiledTokenKind::FunctionName,
                None,
            ));
            toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            emit_as_int_if_ptr_like(lhs, ctx, toks, next_d);
            toks.push(DecompiledToken::new(", ", DecompiledTokenKind::Punctuation, None));
            emit_as_int_if_ptr_like(rhs, ctx, toks, next_d);
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        }
    }
}

fn op_precedence(op: &str) -> u8 {
    match op {
        "||" => 1,
        "&&" => 2,
        "|" => 3,
        "^" => 4,
        "&" => 5,
        "==" | "!=" => 6,
        "<" | "<=" | ">" | ">=" => 7,
        "<<" | ">>" => 8,
        "+" | "-" => 9,
        "*" | "/" | "%" => 10,
        _ => 0,
    }
}

fn emit_as_int_if_ptr_like(
    expr: &IrExpr,
    ctx: &EmitCtx<'_>,
    toks: &mut Vec<DecompiledToken>,
    depth: usize,
) {
    // Cast pointer-like expressions (`Symbol`, `StrLit`, `AddrOf`, pointer vars/casts) to `(__int64)`
    // so assignments, stores, returns, integer args, and binary ops pass GCC 14/15 `-Wint-conversion`.
    if is_ptr_like_expr(expr, &ctx.ptr_vars) {
        let wrap = matches!(expr, IrExpr::Ternary { .. } | IrExpr::Binary { .. });
        toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
        toks.push(DecompiledToken::type_tok("__int64"));
        toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        if wrap {
            toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
        }
        emit_expr_tokens_depth(expr, ctx, toks, depth);
        if wrap {
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        }
    } else {
        emit_expr_tokens_depth(expr, ctx, toks, depth);
    }
}

pub fn emit_file_header(analysis: &AnalysisResult, annotations: &ProjectAnnotations) -> String {
    let mut header = format!(
        "/* This file was generated by the Void-Reverse Decompiler.\n\
         * Target: {} ({}, {})\n\
         * Functions: {} | Exports: {} | Imports: {} | Strings: {}\n\
         */\n\n\
         #ifdef __has_include\n\
         #  if __has_include(<defs.h>)\n\
         #    include <defs.h>\n\
         #  endif\n\
         #endif\n\
         #include <stdint.h>\n\
         #include <stddef.h>\n\
         #include <stdbool.h>\n\
         #include <stdarg.h>\n\n\
         #ifndef _QWORD\n\
         typedef uint64_t _QWORD;\n\
         typedef uint32_t _DWORD;\n\
         typedef uint16_t _WORD;\n\
         typedef uint8_t  _BYTE;\n\
         typedef uint8_t  _UNKNOWN;\n\
         #endif\n\
         #if !defined(_MSC_VER) && !defined(__MINGW32__) && !defined(__MINGW64__)\n\
         typedef int64_t  __int64;\n\
         typedef int16_t  __int16;\n\
         typedef int8_t   __int8;\n\
         #endif\n\
         #ifndef __fastcall\n\
         #  define __fastcall\n\
         #endif\n\
         #ifndef __cdecl\n\
         #  define __cdecl\n\
         #endif\n\
         #ifndef __stdcall\n\
         #  define __stdcall\n\
         #endif\n\
         #ifndef __noreturn\n\
         #  define __noreturn\n\
         #endif\n\
         #if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L\n\
         #  define __VOID_VARARGS ...\n\
         #  define __VOID_VARARGS_CC(cc)\n\
         #else\n\
         #  define __VOID_VARARGS\n\
         #  define __VOID_VARARGS_CC(cc) cc\n\
         #endif\n\
         static inline int64_t __high_smul64(int64_t a, int64_t b) {{ return (int64_t)(((__int128)a * (__int128)b) >> 64); }}\n\
         static inline uint64_t __high_umul64(uint64_t a, uint64_t b) {{ return (uint64_t)(((unsigned __int128)a * (unsigned __int128)b) >> 64); }}\n\
         static inline int32_t __high_smul32(int32_t a, int32_t b) {{ return (int32_t)(((int64_t)a * (int64_t)b) >> 32); }}\n\
         static inline uint32_t __high_umul32(uint32_t a, uint32_t b) {{ return (uint32_t)(((uint64_t)a * (uint64_t)b) >> 32); }}\n\
         #ifndef _MSC_VER\n\
         static inline uint64_t __readgsqword(uint32_t off) {{ return (uint64_t)off; }}\n\
         static inline uint32_t __readgsdword(uint32_t off) {{ return off; }}\n\
         static inline uint16_t __readgsword(uint32_t off) {{ return (uint16_t)off; }}\n\
         static inline uint8_t  __readgsbyte(uint32_t off) {{ return (uint8_t)off; }}\n\
         static inline uint64_t __readfsqword(uint32_t off) {{ return (uint64_t)off; }}\n\
         static inline uint32_t __readfsdword(uint32_t off) {{ return off; }}\n\
         static inline uint16_t __readfsword(uint32_t off) {{ return (uint16_t)off; }}\n\
         static inline uint8_t  __readfsbyte(uint32_t off) {{ return (uint8_t)off; }}\n\
         #endif\n\
         static _QWORD fn_indirect = 0;\n\n",
        analysis.image.file_name,
        analysis.image.format.display_name(),
        analysis.image.arch.display_name(),
        analysis.functions.len(),
        analysis.image.exports.len(),
        analysis.image.imports.len(),
        analysis.strings.len()
    );

    // Emit user-defined structs/enums/typedefs without `#pragma once` or duplicate `#include`s inside `.c`
    if annotations.types_db.user_entries().next().is_some() {
        header.push_str("//-------------------------------------------------------------------------\n");
        header.push_str("// Local Types\n\n");
        for entry in annotations.types_db.user_entries() {
            if let Some(decl) = annotations.types_db.format_c_decl(&entry.name) {
                header.push_str(&decl);
                header.push_str("\n\n");
            }
        }
    }

    header
}

pub fn emit_declarations_and_data(
    analysis: &AnalysisResult,
    _annotations: &ProjectAnnotations,
    func_signatures: &[(u64, String, String)],
    called_names: &rustc_hash::FxHashSet<String>,
    referenced_globals: &rustc_hash::FxHashSet<String>,
    referenced_conds: &rustc_hash::FxHashSet<String>,
) -> (String, String) {
    use rustc_hash::FxHashSet;
    let mut declared_names: FxHashSet<String> = FxHashSet::default();
    // Skip C stdlib/compiler builtins already provided by headers
    for builtin in [
        "__builtin_bswap16",
        "__builtin_bswap32",
        "__builtin_bswap64",
        "__builtin_clz",
        "__builtin_clzll",
        "__high_smul64",
        "__high_umul64",
        "__high_smul32",
        "__high_umul32",
        "__readgsqword",
        "__readgsdword",
        "__readgsword",
        "__readgsbyte",
        "__readfsqword",
        "__readfsdword",
        "__readfsword",
        "__readfsbyte",
    ] {
        declared_names.insert(builtin.to_string());
    }

    let default_abi = crate::decompiler::ir::detect_abi(
        analysis.image.format,
        &analysis.image.arch,
        &[],
    );
    let cc_prefix = match default_abi {
        AbiConv::Win64 => "__VOID_VARARGS_CC(__fastcall) ",
        _ => "",
    };

    let mut decls = String::with_capacity(analysis.functions.len() * 48 + 256);
    decls.push_str("//-------------------------------------------------------------------------\n");
    decls.push_str("// Function declarations\n\n");

    let mut defined_func_names: FxHashSet<String> = FxHashSet::default();
    for (_, cname, _) in func_signatures {
        defined_func_names.insert(cname.clone());
    }

    for imp in &analysis.image.imports {
        if !imp.name.is_empty() {
            let cname = sanitize_c_ident(&imp.name);
            if !defined_func_names.contains(&cname) && declared_names.insert(cname.clone()) {
                decls.push_str(&format!(
                    "extern __int64 {cc_prefix}{cname}(__VOID_VARARGS);\n"
                ));
            }
        }
    }
    for called in called_names {
        if !defined_func_names.contains(called) && declared_names.insert(called.clone()) {
            decls.push_str(&format!(
                "extern __int64 {cc_prefix}{called}(__VOID_VARARGS);\n"
            ));
        }
    }
    if !analysis.image.imports.is_empty() || !called_names.is_empty() {
        decls.push('\n');
    }

    for (va, cname, sig) in func_signatures {
        if declared_names.insert(cname.clone()) {
            decls.push_str(&format!("{sig}; // 0x{va:X}\n"));
        }
    }
    decls.push('\n');

    let mut data = String::with_capacity(analysis.strings.len() * 64 + 1024);
    data.push_str("//-------------------------------------------------------------------------\n");
    data.push_str("// Data declarations\n\n");

    for sym in &analysis.image.symbols {
        if sym.kind == SymbolKind::Object && sym.va != 0 && !sym.name.is_empty() {
            let cname = sanitize_c_ident(&sym.name);
            if declared_names.insert(cname.clone()) {
                data.push_str(&format!(
                    "_UNKNOWN {cname}; // 0x{:X} (size={})\n",
                    sym.va, sym.size
                ));
            }
        }
    }

    for g in referenced_globals {
        if declared_names.insert(g.clone()) {
            data.push_str(&format!("static _QWORD {g} = 0;\n"));
        }
    }
    for c in referenced_conds {
        if declared_names.insert(c.clone()) {
            data.push_str(&format!("static int {c} = 0;\n"));
        }
    }

    for s in &analysis.strings {
        let sym_name = format!("aStr_{:X}", s.va);
        if declared_names.insert(sym_name.clone()) {
            let lit = format_c_string_literal(&s.value);
            data.push_str(&format!(
                "const char {sym_name}[] = {}; // {} (xrefs={})\n",
                lit, s.section, s.xref_count
            ));
        }
    }

    if !analysis.image.init_array.is_empty() {
        data.push_str("\n// .init_array\n");
        for (i, &va) in analysis.image.init_array.iter().enumerate() {
            data.push_str(&format!("// init_array[{i}] = 0x{va:X}\n"));
        }
    }
    data.push('\n');
    (decls, data)
}
