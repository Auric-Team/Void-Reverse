use crate::core::types::{AnalysisResult, ProjectAnnotations, SymbolKind};
use crate::decompiler::ir::{CallTarget, IrExpr, IrStmt, LiftedFunction};
use crate::decompiler::structurer::StmtNode;
use crate::decompiler::{
    format_c_string_literal, sanitize_c_ident, DecompiledFunction, DecompiledLine,
    DecompiledToken, DecompiledTokenKind,
};
use rustc_hash::FxHashMap;

struct LineEmitter {
    lines: Vec<DecompiledLine>,
    va_to_line: FxHashMap<u64, usize>,
}

impl LineEmitter {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            va_to_line: FxHashMap::default(),
        }
    }

    fn push_line(&mut self, source_va: Option<u64>, indent: u8, tokens: Vec<DecompiledToken>) {
        let line_no = self.lines.len() + 1;
        let mut plain = String::with_capacity(indent as usize * 2 + 48);
        for _ in 0..indent {
            plain.push_str("  ");
        }
        let mut final_tokens = Vec::with_capacity(tokens.len() + 1);
        if indent > 0 {
            final_tokens.push(DecompiledToken::new(
                "  ".repeat(indent as usize),
                DecompiledTokenKind::Punctuation,
                None,
            ));
        }
        for t in tokens {
            plain.push_str(&t.text);
            final_tokens.push(t);
        }
        if let Some(va) = source_va {
            self.va_to_line.entry(va).or_insert(line_no);
        }
        self.lines.push(DecompiledLine {
            line_no,
            source_va,
            indent,
            tokens: final_tokens,
            plain,
        });
    }
}

pub fn format_signature(func: &LiftedFunction) -> String {
    let mut sig = String::new();
    sig.push_str(&func.return_type);
    sig.push(' ');
    if !func.params.is_empty() {
        sig.push_str("__fastcall ");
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
        sig.push(' ');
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

    if let Some(c) = annotations.comments.get(&func.va) {
        em.push_line(
            Some(func.va),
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
    sig_tokens.push(DecompiledToken::new(
        &func.return_type,
        DecompiledTokenKind::Type,
        None,
    ));
    sig_tokens.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
    if !func.params.is_empty() {
        sig_tokens.push(DecompiledToken::new(
            "__fastcall ",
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
        sig_tokens.push(DecompiledToken::new(ty, DecompiledTokenKind::Type, None));
        sig_tokens.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
        sig_tokens.push(DecompiledToken::new(pname, DecompiledTokenKind::Variable, None));
    }
    sig_tokens.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
    em.push_line(Some(func.va), 0, sig_tokens);

    em.push_line(
        None,
        0,
        vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
    );

    // Local declarations
    for local in &func.locals {
        let mut toks = vec![
            DecompiledToken::new(&local.ty, DecompiledTokenKind::Type, None),
            DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None),
            DecompiledToken::new(&local.name, DecompiledTokenKind::Variable, None),
            DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
        ];
        if let Some(c) = &local.comment {
            toks.push(DecompiledToken::new(
                format!(" // {c}"),
                DecompiledTokenKind::Comment,
                None,
            ));
        }
        em.push_line(None, 1, toks);
    }
    if !func.locals.is_empty() {
        em.push_line(None, 0, Vec::new());
    }

    let mut has_stmts = false;
    let is_void = func.return_type == "void";
    emit_stmt_node(&mut em, body, 1, is_void, arity_map, &mut has_stmts);
    if !has_stmts {
        em.push_line(
            Some(func.va),
            1,
            vec![DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None)],
        );
    }

    em.push_line(
        None,
        0,
        vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
    );

    DecompiledFunction {
        va: func.va,
        name: func.name.clone(),
        signature,
        lines: em.lines,
        va_to_line: em.va_to_line,
        warnings: func.warnings.clone(),
    }
}

fn emit_stmt_node(
    em: &mut LineEmitter,
    node: &StmtNode,
    indent: u8,
    is_void: bool,
    arity_map: Option<&FxHashMap<u64, usize>>,
    has_stmts: &mut bool,
) {
    match node {
        StmtNode::Seq(items) => {
            for item in items {
                emit_stmt_node(em, item, indent, is_void, arity_map, has_stmts);
            }
        }
        StmtNode::Label(id) => {
            *has_stmts = true;
            em.push_line(
                None,
                0,
                vec![
                    DecompiledToken::new(format!("LABEL_{id}"), DecompiledTokenKind::Label, None),
                    DecompiledToken::new(": ;", DecompiledTokenKind::Punctuation, None),
                ],
            );
        }
        StmtNode::Goto(id) => {
            *has_stmts = true;
            em.push_line(
                None,
                indent,
                vec![
                    DecompiledToken::new("goto ", DecompiledTokenKind::Keyword, None),
                    DecompiledToken::new(format!("LABEL_{id}"), DecompiledTokenKind::Label, None),
                    DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None),
                ],
            );
        }
        StmtNode::BlockStmts { stmts, .. } => {
            for stmt in stmts {
                emit_ir_stmt(em, stmt, indent, is_void, arity_map, has_stmts);
            }
        }
        StmtNode::If {
            cond,
            then_branch,
            else_branch,
        } => {
            *has_stmts = true;
            let mut toks = vec![
                DecompiledToken::new("if", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(cond, arity_map, &mut toks);
            toks.push(DecompiledToken::new(" )", DecompiledTokenKind::Punctuation, None));
            em.push_line(None, indent, toks);
            em.push_line(
                None,
                indent,
                vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
            );
            emit_stmt_node(em, then_branch, indent + 1, is_void, arity_map, has_stmts);
            em.push_line(
                None,
                indent,
                vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
            );
            if let Some(eb) = else_branch {
                em.push_line(
                    None,
                    indent,
                    vec![DecompiledToken::new("else", DecompiledTokenKind::Keyword, None)],
                );
                em.push_line(
                    None,
                    indent,
                    vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
                );
                emit_stmt_node(em, eb, indent + 1, is_void, arity_map, has_stmts);
                em.push_line(
                    None,
                    indent,
                    vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
                );
            }
        }
        StmtNode::While { cond, body } => {
            *has_stmts = true;
            let mut toks = vec![
                DecompiledToken::new("while", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(cond, arity_map, &mut toks);
            toks.push(DecompiledToken::new(" )", DecompiledTokenKind::Punctuation, None));
            em.push_line(None, indent, toks);
            em.push_line(
                None,
                indent,
                vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
            );
            emit_stmt_node(em, body, indent + 1, is_void, arity_map, has_stmts);
            em.push_line(
                None,
                indent,
                vec![DecompiledToken::new("}", DecompiledTokenKind::Punctuation, None)],
            );
        }
        StmtNode::DoWhile { body, cond } => {
            *has_stmts = true;
            em.push_line(
                None,
                indent,
                vec![DecompiledToken::new("do", DecompiledTokenKind::Keyword, None)],
            );
            em.push_line(
                None,
                indent,
                vec![DecompiledToken::new("{", DecompiledTokenKind::Punctuation, None)],
            );
            emit_stmt_node(em, body, indent + 1, is_void, arity_map, has_stmts);
            let mut toks = vec![
                DecompiledToken::new("} ", DecompiledTokenKind::Punctuation, None),
                DecompiledToken::new("while", DecompiledTokenKind::Keyword, None),
                DecompiledToken::new(" ( ", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(cond, arity_map, &mut toks);
            toks.push(DecompiledToken::new(" );", DecompiledTokenKind::Punctuation, None));
            em.push_line(None, indent, toks);
        }
    }
}

fn emit_ir_stmt(
    em: &mut LineEmitter,
    stmt: &IrStmt,
    indent: u8,
    is_void: bool,
    arity_map: Option<&FxHashMap<u64, usize>>,
    has_stmts: &mut bool,
) {
    match stmt {
        IrStmt::Assign {
            va,
            dst,
            expr,
            comment,
        } => {
            *has_stmts = true;
            let mut toks = vec![
                DecompiledToken::new(dst, DecompiledTokenKind::Variable, None),
                DecompiledToken::new(" = ", DecompiledTokenKind::Operator, None),
            ];
            emit_expr_tokens(expr, arity_map, &mut toks);
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(Some(*va), indent, toks);
        }
        IrStmt::Store {
            va,
            ptr,
            size,
            value,
            comment,
        } => {
            *has_stmts = true;
            let cast_ty = ptr_cast_for_size(*size, false);
            let mut toks = vec![
                DecompiledToken::new("*", DecompiledTokenKind::Operator, None),
                DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None),
                DecompiledToken::new(cast_ty, DecompiledTokenKind::Type, None),
                DecompiledToken::new(")(", DecompiledTokenKind::Punctuation, None),
            ];
            emit_expr_tokens(ptr, arity_map, &mut toks);
            toks.push(DecompiledToken::new(") = ", DecompiledTokenKind::Operator, None));
            emit_expr_tokens(value, arity_map, &mut toks);
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(Some(*va), indent, toks);
        }
        IrStmt::CallStmt {
            va,
            result,
            target,
            args,
            comment,
        } => {
            *has_stmts = true;
            let mut toks = Vec::new();
            if let Some(res) = result {
                toks.push(DecompiledToken::new(res, DecompiledTokenKind::Variable, None));
                toks.push(DecompiledToken::new(" = ", DecompiledTokenKind::Operator, None));
            }
            emit_call_tokens(target, args, arity_map, &mut toks);
            toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
            if let Some(c) = comment {
                toks.push(DecompiledToken::new(
                    format!(" // {c}"),
                    DecompiledTokenKind::Comment,
                    None,
                ));
            }
            em.push_line(Some(*va), indent, toks);
        }
        IrStmt::Return { va, value, comment } => {
            *has_stmts = true;
            if is_void {
                if let Some(v) = value {
                    let mut expr_toks = Vec::new();
                    emit_expr_tokens(v, arity_map, &mut expr_toks);
                    expr_toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
                    em.push_line(Some(*va), indent, expr_toks);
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
                em.push_line(Some(*va), indent, toks);
            } else {
                let mut toks = vec![DecompiledToken::new("return", DecompiledTokenKind::Keyword, None)];
                if let Some(v) = value {
                    toks.push(DecompiledToken::new(" ", DecompiledTokenKind::Punctuation, None));
                    emit_expr_tokens(v, arity_map, &mut toks);
                }
                toks.push(DecompiledToken::new(";", DecompiledTokenKind::Punctuation, None));
                if let Some(c) = comment {
                    toks.push(DecompiledToken::new(
                        format!(" // {c}"),
                        DecompiledTokenKind::Comment,
                        None,
                    ));
                }
                em.push_line(Some(*va), indent, toks);
            }
        }
        IrStmt::Comment { va, text } => {
            *has_stmts = true;
            em.push_line(
                Some(*va),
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

fn emit_call_tokens(
    target: &CallTarget,
    args: &[IrExpr],
    arity_map: Option<&FxHashMap<u64, usize>>,
    toks: &mut Vec<DecompiledToken>,
) {
    match target {
        CallTarget::Direct { va, name } => {
            let needs_cast = arity_map
                .and_then(|m| m.get(va))
                .is_some_and(|&expected| expected != args.len());
            if needs_cast {
                toks.push(DecompiledToken::new("((", DecompiledTokenKind::Punctuation, None));
                toks.push(DecompiledToken::new("__int64", DecompiledTokenKind::Type, None));
                toks.push(DecompiledToken::new(
                    " (__fastcall *)())",
                    DecompiledTokenKind::Punctuation,
                    None,
                ));
                toks.push(DecompiledToken::new(
                    sanitize_c_ident(name),
                    DecompiledTokenKind::FunctionName,
                    Some(*va),
                ));
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            } else {
                toks.push(DecompiledToken::new(
                    sanitize_c_ident(name),
                    DecompiledTokenKind::FunctionName,
                    Some(*va),
                ));
            }
        }
        CallTarget::Indirect(expr) => {
            toks.push(DecompiledToken::new("((", DecompiledTokenKind::Punctuation, None));
            toks.push(DecompiledToken::new("__int64", DecompiledTokenKind::Type, None));
            toks.push(DecompiledToken::new(
                " (__fastcall *)())",
                DecompiledTokenKind::Punctuation,
                None,
            ));
            emit_expr_tokens(expr, arity_map, toks);
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        }
    }
    toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            toks.push(DecompiledToken::new(", ", DecompiledTokenKind::Punctuation, None));
        }
        emit_expr_tokens(arg, arity_map, toks);
    }
    toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
}

fn emit_expr_tokens(
    expr: &IrExpr,
    arity_map: Option<&FxHashMap<u64, usize>>,
    toks: &mut Vec<DecompiledToken>,
) {
    match expr {
        IrExpr::Var(v) => toks.push(DecompiledToken::new(v, DecompiledTokenKind::Variable, None)),
        IrExpr::Imm(n) => {
            let txt = if *n >= 0 && *n <= 9 {
                format!("{n}")
            } else if *n < 0 && *n >= -9 {
                format!("{n}")
            } else if *n < 0 {
                format!("-0x{:X}", n.unsigned_abs())
            } else {
                format!("0x{:X}", *n as u64)
            };
            toks.push(DecompiledToken::new(txt, DecompiledTokenKind::Number, None));
        }
        IrExpr::UImm(n) => {
            let txt = if *n <= 9 {
                format!("{n}u")
            } else {
                format!("0x{:X}uLL", n)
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
            emit_expr_tokens(inner, arity_map, toks);
        }
        IrExpr::Deref { ptr, size, signed } => {
            if let IrExpr::AddrOf(inner) = ptr.as_ref() {
                if matches!(inner.as_ref(), IrExpr::Symbol { .. } | IrExpr::Var(_)) {
                    emit_expr_tokens(inner, arity_map, toks);
                    return;
                }
            }
            let cast_ty = ptr_cast_for_size(*size, *signed);
            toks.push(DecompiledToken::new("*(", DecompiledTokenKind::Punctuation, None));
            toks.push(DecompiledToken::new(cast_ty, DecompiledTokenKind::Type, None));
            toks.push(DecompiledToken::new(")(", DecompiledTokenKind::Punctuation, None));
            emit_expr_tokens(ptr, arity_map, toks);
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        }
        IrExpr::Unary { op, expr } => {
            toks.push(DecompiledToken::new(*op, DecompiledTokenKind::Operator, None));
            toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            emit_expr_tokens(expr, arity_map, toks);
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
        }
        IrExpr::Binary { op, lhs, rhs } => {
            let wrap_l = matches!(lhs.as_ref(), IrExpr::Binary { .. });
            let wrap_r = matches!(rhs.as_ref(), IrExpr::Binary { .. });
            if wrap_l {
                toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            }
            emit_binary_operand(lhs, arity_map, toks);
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
            emit_binary_operand(rhs, arity_map, toks);
            if wrap_r {
                toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            }
        }
        IrExpr::Cast { ty, expr } => {
            toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
            toks.push(DecompiledToken::new(*ty, DecompiledTokenKind::Type, None));
            toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
            emit_expr_tokens(expr, arity_map, toks);
        }
        IrExpr::Call { target, args } => emit_call_tokens(target, args, arity_map, toks),
        IrExpr::Ternary {
            cond,
            then_e,
            else_e,
        } => {
            emit_expr_tokens(cond, arity_map, toks);
            toks.push(DecompiledToken::new(" ? ", DecompiledTokenKind::Operator, None));
            emit_expr_tokens(then_e, arity_map, toks);
            toks.push(DecompiledToken::new(" : ", DecompiledTokenKind::Operator, None));
            emit_expr_tokens(else_e, arity_map, toks);
        }
    }
}

fn emit_binary_operand(
    expr: &IrExpr,
    arity_map: Option<&FxHashMap<u64, usize>>,
    toks: &mut Vec<DecompiledToken>,
) {
    if matches!(expr, IrExpr::Symbol { .. } | IrExpr::StrLit { .. }) {
        toks.push(DecompiledToken::new("(", DecompiledTokenKind::Punctuation, None));
        toks.push(DecompiledToken::new("__int64", DecompiledTokenKind::Type, None));
        toks.push(DecompiledToken::new(")", DecompiledTokenKind::Punctuation, None));
    }
    emit_expr_tokens(expr, arity_map, toks);
}

pub fn emit_file_header(analysis: &AnalysisResult, _annotations: &ProjectAnnotations) -> String {
    format!(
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
         #ifndef __noreturn\n\
         #  define __noreturn\n\
         #endif\n\
         static _QWORD fn_indirect = 0;\n\n",
        analysis.image.file_name,
        analysis.image.format.display_name(),
        analysis.image.arch.display_name(),
        analysis.functions.len(),
        analysis.image.exports.len(),
        analysis.image.imports.len(),
        analysis.strings.len()
    )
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
                decls.push_str(&format!("extern __int64 __fastcall {cname}();\n"));
            }
        }
    }
    for called in called_names {
        if !defined_func_names.contains(called) && declared_names.insert(called.clone()) {
            decls.push_str(&format!("extern __int64 __fastcall {called}();\n"));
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
                data.push_str(&format!("_UNKNOWN {cname}; // 0x{:X} (size={})\n", sym.va, sym.size));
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
        let lit = format_c_string_literal(&s.value);
        data.push_str(&format!(
            "const char aStr_{:X}[] = {}; // {} (xrefs={})\n",
            s.va, lit, s.section, s.xref_count
        ));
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
