use crate::core::types::{
    AnalysisResult, Architecture, BasicBlock, CfgGraph, EdgeKind, FunctionInfo, InsnKind,
    Instruction, ProjectAnnotations,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone)]
pub enum CallTarget {
    Direct { va: u64, name: String },
    Indirect(Box<IrExpr>),
}

#[derive(Debug, Clone)]
pub enum IrExpr {
    Var(String),
    Imm(i64),
    UImm(u64),
    StrLit { va: u64, value: String },
    Symbol { va: u64, name: String },
    Deref { ptr: Box<IrExpr>, size: u8, signed: bool },
    AddrOf(Box<IrExpr>),
    Unary { op: &'static str, expr: Box<IrExpr> },
    Binary { op: &'static str, lhs: Box<IrExpr>, rhs: Box<IrExpr> },
    Cast { ty: &'static str, expr: Box<IrExpr> },
    Call { target: CallTarget, args: Vec<IrExpr> },
    Ternary { cond: Box<IrExpr>, then_e: Box<IrExpr>, else_e: Box<IrExpr> },
}

#[derive(Debug, Clone)]
pub enum IrStmt {
    Assign {
        va: u64,
        dst: String,
        expr: IrExpr,
        comment: Option<String>,
    },
    Store {
        va: u64,
        ptr: IrExpr,
        size: u8,
        value: IrExpr,
        comment: Option<String>,
    },
    CallStmt {
        va: u64,
        result: Option<String>,
        target: CallTarget,
        args: Vec<IrExpr>,
        comment: Option<String>,
    },
    Return {
        va: u64,
        value: Option<IrExpr>,
        comment: Option<String>,
    },
    CondJump {
        va: u64,
        cond: IrExpr,
        target_va: u64,
    },
    Jump {
        va: u64,
        target_va: u64,
    },
    Comment {
        va: u64,
        text: String,
    },
}

#[derive(Debug, Clone)]
pub struct LocalDecl {
    pub name: String,
    pub ty: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LiftedBlock {
    pub id: usize,
    pub start_va: u64,
    pub end_va: u64,
    pub stmts: Vec<IrStmt>,
    pub succs: Vec<(usize, EdgeKind)>,
    pub preds: Vec<usize>,
    pub branch_cond: Option<IrExpr>,
    pub true_target: Option<usize>,
    pub false_target: Option<usize>,
    pub uncond_target: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct LiftedFunction {
    pub va: u64,
    pub name: String,
    pub return_type: String,
    pub params: Vec<(String, String)>,
    pub locals: Vec<LocalDecl>,
    pub blocks: Vec<LiftedBlock>,
    pub warnings: Vec<String>,
    pub is_noreturn: bool,
}

#[derive(Debug, Clone)]
struct FlagState {
    lhs: IrExpr,
    rhs: IrExpr,
    is_test: bool,
}

#[derive(Debug, Clone)]
struct RegValue {
    expr: IrExpr,
    const_va: Option<u64>,
    adrp_page: Option<u64>,
}

pub struct SymbolLookup {
    pub symbol_by_va: FxHashMap<u64, String>,
    pub func_by_va: FxHashMap<u64, String>,
}

impl SymbolLookup {
    pub fn build(analysis: &AnalysisResult, annotations: &ProjectAnnotations) -> Self {
        let mut symbol_by_va = FxHashMap::default();
        for sym in &analysis.image.symbols {
            if sym.va != 0 && !sym.name.is_empty() {
                let name = sym.demangled.clone().unwrap_or_else(|| sym.name.clone());
                symbol_by_va.entry(sym.va).or_insert(name);
            }
        }
        for stub in &analysis.image.plt_stubs {
            symbol_by_va.entry(stub.stub_va).or_insert_with(|| stub.name.clone());
            symbol_by_va.entry(stub.got_va).or_insert_with(|| stub.name.clone());
        }
        let mut func_by_va = FxHashMap::default();
        for f in &analysis.functions {
            let name = annotations
                .renames
                .get(&f.va)
                .cloned()
                .unwrap_or_else(|| f.name.clone());
            func_by_va.insert(f.va, name);
        }
        Self {
            symbol_by_va,
            func_by_va,
        }
    }
}

struct LiftCtx<'a> {
    analysis: &'a AnalysisResult,
    annotations: &'a ProjectAnnotations,
    arch: &'a Architecture,
    reg_to_var: FxHashMap<String, String>,
    stack_to_var: FxHashMap<i64, String>,
    locals: Vec<LocalDecl>,
    local_set: FxHashSet<String>,
    next_var_idx: usize,
    param_regs_used: Vec<(usize, String, bool)>,
    writes_ret_reg: bool,
    ret_is_32bit: bool,
    warnings: Vec<String>,
    lookup: &'a SymbolLookup,
}

impl<'a> LiftCtx<'a> {
    fn new(
        analysis: &'a AnalysisResult,
        annotations: &'a ProjectAnnotations,
        arch: &'a Architecture,
        lookup: &'a SymbolLookup,
    ) -> Self {
        Self {
            analysis,
            annotations,
            arch,
            reg_to_var: FxHashMap::default(),
            stack_to_var: FxHashMap::default(),
            locals: Vec::new(),
            local_set: FxHashSet::default(),
            next_var_idx: 1,
            param_regs_used: Vec::new(),
            writes_ret_reg: false,
            ret_is_32bit: false,
            warnings: Vec::new(),
            lookup,
        }
    }

    fn alloc_local(&mut self, ty: &str, comment: Option<String>) -> String {
        let name = format!("v{}", self.next_var_idx);
        self.next_var_idx += 1;
        self.local_set.insert(name.clone());
        self.locals.push(LocalDecl {
            name: name.clone(),
            ty: ty.to_string(),
            comment,
        });
        name
    }

    fn canon_reg(&self, reg: &str) -> (String, bool) {
        let r = reg.trim().to_ascii_lowercase();
        match self.arch {
            Architecture::AArch64 => {
                if let Some(rest) = r.strip_prefix('w') {
                    if rest == "zr" {
                        return ("xzr".to_string(), true);
                    }
                    if rest == "sp" {
                        return ("sp".to_string(), true);
                    }
                    if rest.chars().all(|c| c.is_ascii_digit()) {
                        return (format!("x{rest}"), true);
                    }
                }
                (r, false)
            }
            Architecture::X86_64 => {
                let (c, is32) = match r.as_str() {
                    "eax" | "ax" | "al" | "ah" => ("rax", true),
                    "ebx" | "bx" | "bl" | "bh" => ("rbx", true),
                    "ecx" | "cx" | "cl" | "ch" => ("rcx", true),
                    "edx" | "dx" | "dl" | "dh" => ("rdx", true),
                    "esi" | "si" | "sil" => ("rsi", true),
                    "edi" | "di" | "dil" => ("rdi", true),
                    "ebp" | "bp" | "bpl" => ("rbp", true),
                    "esp" | "sp" | "spl" => ("rsp", true),
                    _ if r.starts_with('r') && (r.ends_with('d') || r.ends_with('w') || r.ends_with('b')) => {
                        let base = &r[..r.len() - 1];
                        if base[1..].chars().all(|c| c.is_ascii_digit()) {
                            return (base.to_string(), true);
                        }
                        return (r, false);
                    }
                    _ => return (r, false),
                };
                (c.to_string(), is32)
            }
            Architecture::X86 => {
                let c = match r.as_str() {
                    "eax" | "ax" | "al" | "ah" => "eax",
                    "ebx" | "bx" | "bl" | "bh" => "ebx",
                    "ecx" | "cx" | "cl" | "ch" => "ecx",
                    "edx" | "dx" | "dl" | "dh" => "edx",
                    "esi" | "si" => "esi",
                    "edi" | "di" => "edi",
                    "ebp" | "bp" => "ebp",
                    "esp" | "sp" => "esp",
                    _ => r.as_str(),
                };
                (c.to_string(), true)
            }
            Architecture::Arm32 => (r, true),
            Architecture::Unknown(_) => (r, false),
        }
    }

    fn param_index_for_reg(&self, canon: &str) -> Option<usize> {
        match self.arch {
            Architecture::AArch64 => match canon {
                "x0" => Some(1),
                "x1" => Some(2),
                "x2" => Some(3),
                "x3" => Some(4),
                "x4" => Some(5),
                "x5" => Some(6),
                "x6" => Some(7),
                "x7" => Some(8),
                _ => None,
            },
            Architecture::X86_64 => {
                // Handle both Win64 and SysV common arg regs cleanly
                match canon {
                    "rcx" | "rdi" => Some(1),
                    "rdx" | "rsi" => Some(2),
                    "r8" => Some(3),
                    "r9" => Some(4),
                    _ => None,
                }
            }
            Architecture::Arm32 => match canon {
                "r0" => Some(1),
                "r1" => Some(2),
                "r2" => Some(3),
                "r3" => Some(4),
                _ => None,
            },
            _ => None,
        }
    }

    fn is_ret_reg(&self, canon: &str) -> bool {
        match self.arch {
            Architecture::AArch64 => canon == "x0",
            Architecture::X86_64 => canon == "rax",
            Architecture::X86 => canon == "eax",
            Architecture::Arm32 => canon == "r0",
            _ => false,
        }
    }

    fn resolve_va_expr(&self, va: u64) -> IrExpr {
        if let Some(&idx) = self.analysis.string_by_va.get(&va) {
            if let Some(s) = self.analysis.strings.get(idx) {
                return IrExpr::StrLit {
                    va,
                    value: s.value.clone(),
                };
            }
        }
        if let Some(s) = self.analysis.image.read_cstr(va, 256) {
            if s.len() >= 2 {
                return IrExpr::StrLit { va, value: s };
            }
        }
        if let Some(name) = self.lookup.func_by_va.get(&va) {
            return IrExpr::Symbol {
                va,
                name: name.clone(),
            };
        }
        if let Some(name) = self.lookup.symbol_by_va.get(&va) {
            return IrExpr::Symbol {
                va,
                name: name.clone(),
            };
        }
        IrExpr::Symbol {
            va,
            name: format!("unk_{:X}", va),
        }
    }

    fn resolve_call_target(&mut self, insn: &Instruction, reg_vals: &FxHashMap<String, RegValue>) -> CallTarget {
        if let Some(t) = insn.branch_target {
            if let Some(name) = self.lookup.func_by_va.get(&t) {
                return CallTarget::Direct {
                    va: t,
                    name: name.clone(),
                };
            }
            if let Some(name) = self.lookup.symbol_by_va.get(&t) {
                return CallTarget::Direct {
                    va: t,
                    name: name.clone(),
                };
            }
            return CallTarget::Direct {
                va: t,
                name: format!("sub_{:X}", t),
            };
        }
        if let Some(t) = insn.mem_ref {
            if let Some(name) = self.lookup.symbol_by_va.get(&t) {
                return CallTarget::Direct {
                    va: t,
                    name: name.clone(),
                };
            }
        }
        let op = insn.operands.trim();
        if op.contains('[') {
            if matches!(self.arch, Architecture::X86_64 | Architecture::X86) {
                let expr = read_x86_operand(self, op, insn.mem_ref, reg_vals);
                return CallTarget::Indirect(Box::new(expr));
            }
            if let Some((base, idx_reg, disp)) = parse_bracket_mem(op) {
                let ptr = build_ptr_expr(self, &base, idx_reg.as_deref(), disp, reg_vals);
                return CallTarget::Indirect(Box::new(IrExpr::Deref {
                    ptr: Box::new(ptr),
                    size: 8,
                    signed: false,
                }));
            }
        }
        let (canon, _) = self.canon_reg(op);
        if let Some(rv) = reg_vals.get(&canon) {
            if let Some(va) = rv.const_va {
                if let Some(name) = self.lookup.symbol_by_va.get(&va).or_else(|| self.lookup.func_by_va.get(&va)) {
                    return CallTarget::Direct {
                        va,
                        name: name.clone(),
                    };
                }
            }
            return CallTarget::Indirect(Box::new(rv.expr.clone()));
        }
        if canon.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !canon.is_empty() {
            let expr = self.var_for_reg_read(op, reg_vals);
            CallTarget::Indirect(Box::new(expr))
        } else {
            CallTarget::Indirect(Box::new(IrExpr::Var("fn_indirect".to_string())))
        }
    }

    fn var_for_reg_read(&mut self, reg: &str, reg_vals: &FxHashMap<String, RegValue>) -> IrExpr {
        let (canon, is32) = self.canon_reg(reg);
        if canon == "xzr" {
            return IrExpr::Imm(0);
        }
        if let Some(rv) = reg_vals.get(&canon) {
            return rv.expr.clone();
        }
        if let Some(var) = self.reg_to_var.get(&canon) {
            return IrExpr::Var(var.clone());
        }
        if let Some(p_idx) = self.param_index_for_reg(&canon) {
            let pname = format!("a{p_idx}");
            if !self.param_regs_used.iter().any(|(idx, _, _)| *idx == p_idx) {
                self.param_regs_used.push((p_idx, pname.clone(), is32));
            }
            return IrExpr::Var(pname);
        }
        let ty = if is32 { "int" } else { "__int64" };
        let v = self.alloc_local(ty, Some(canon.clone()));
        self.reg_to_var.insert(canon, v.clone());
        IrExpr::Var(v)
    }

    fn var_for_reg_write(&mut self, reg: &str) -> String {
        let (canon, is32) = self.canon_reg(reg);
        if self.is_ret_reg(&canon) {
            self.writes_ret_reg = true;
            self.ret_is_32bit = is32;
        }
        if let Some(var) = self.reg_to_var.get(&canon) {
            return var.clone();
        }
        let ty = if is32 { "int" } else { "__int64" };
        let v = self.alloc_local(ty, Some(canon.clone()));
        self.reg_to_var.insert(canon, v.clone());
        v
    }

    fn var_for_stack_param(&mut self, param_idx: usize) -> String {
        let pname = format!("a{param_idx}");
        if !self.param_regs_used.iter().any(|(idx, _, _)| *idx == param_idx) {
            self.param_regs_used.push((param_idx, pname.clone(), true));
        }
        pname
    }

    fn var_for_stack(&mut self, offset: i64, size_bytes: u8) -> String {
        if let Some(v) = self.stack_to_var.get(&offset) {
            return v.clone();
        }
        let ty = match size_bytes {
            1 => "char",
            2 => "__int16",
            4 => "int",
            _ => "__int64",
        };
        let comment = if offset < 0 {
            format!("[sp-0x{:X}]", offset.unsigned_abs())
        } else {
            format!("[sp+0x{:X}]", offset as u64)
        };
        let v = self.alloc_local(ty, Some(comment));
        self.stack_to_var.insert(offset, v.clone());
        v
    }
}

pub fn lift_function(
    analysis: &AnalysisResult,
    func_va: u64,
    annotations: &ProjectAnnotations,
) -> LiftedFunction {
    let lookup = SymbolLookup::build(analysis, annotations);
    lift_function_with_lookup(analysis, func_va, annotations, &lookup)
}

pub fn lift_function_with_lookup(
    analysis: &AnalysisResult,
    func_va: u64,
    annotations: &ProjectAnnotations,
    lookup: &SymbolLookup,
) -> LiftedFunction {
    let func_info = analysis.function_at(func_va);
    let default_name = func_info
        .map(|f| f.name.clone())
        .unwrap_or_else(|| format!("sub_{:X}", func_va));
    let name = annotations
        .renames
        .get(&func_va)
        .cloned()
        .unwrap_or(default_name);

    let mut ctx = LiftCtx::new(analysis, annotations, &analysis.image.arch, lookup);

    let cfg: Option<&CfgGraph> = analysis.cfgs.get(&func_va);
    let insns_fallback = analysis.disasm_by_func.get(&func_va);

    let raw_blocks: Vec<BasicBlock> = if let Some(g) = cfg {
        g.blocks.clone()
    } else if let Some(insns) = insns_fallback {
        let end_va = insns.last().map(|i| i.va + i.bytes.len() as u64).unwrap_or(func_va);
        vec![BasicBlock {
            id: 0,
            start_va: func_va,
            end_va,
            insns: insns.clone(),
            succs: Vec::new(),
            preds: Vec::new(),
        }]
    } else {
        ctx.warnings.push("No disassembled instructions available for function".to_string());
        Vec::new()
    };

    let mut va_to_block = FxHashMap::default();
    for (idx, b) in raw_blocks.iter().enumerate() {
        va_to_block.insert(b.start_va, idx);
    }

    let mut lifted_blocks = Vec::with_capacity(raw_blocks.len());
    let mut is_noreturn = false;

    for blk in &raw_blocks {
        let mut lb = lift_block(&mut ctx, blk, &va_to_block, func_info);
        if let Some(last) = lb.stmts.last() {
            if matches!(last, IrStmt::CallStmt { target: CallTarget::Direct { name, .. }, .. } if is_noreturn_name(name)) {
                is_noreturn = true;
            }
        }
        for edge in &blk.succs {
            lb.succs.push((edge.to_block, edge.kind));
            match edge.kind {
                EdgeKind::TrueBranch => lb.true_target = Some(edge.to_block),
                EdgeKind::FalseBranch | EdgeKind::Fallthrough => {
                    if lb.branch_cond.is_some() {
                        lb.false_target = Some(edge.to_block);
                    } else {
                        lb.uncond_target = Some(edge.to_block);
                    }
                }
                EdgeKind::Unconditional => lb.uncond_target = Some(edge.to_block),
                EdgeKind::Indirect | EdgeKind::SwitchCase => {}
            }
        }
        lb.preds = blk.preds.clone();
        lifted_blocks.push(lb);
    }

    ctx.param_regs_used.sort_by_key(|(idx, _, _)| *idx);
    let params: Vec<(String, String)> = ctx
        .param_regs_used
        .iter()
        .map(|(_, pname, is32)| {
            let ty = if *is32 { "int" } else { "__int64" }.to_string();
            (ty, pname.clone())
        })
        .collect();

    let return_type = if is_noreturn && !ctx.writes_ret_reg {
        "void".to_string()
    } else if !ctx.writes_ret_reg {
        "void".to_string()
    } else if ctx.ret_is_32bit {
        "int".to_string()
    } else {
        "__int64".to_string()
    };

    LiftedFunction {
        va: func_va,
        name,
        return_type,
        params,
        locals: ctx.locals,
        blocks: lifted_blocks,
        warnings: ctx.warnings,
        is_noreturn,
    }
}

fn is_noreturn_name(name: &str) -> bool {
    matches!(
        name,
        "abort" | "__stack_chk_fail" | "_exit" | "exit" | "__assert2" | "__assert_fail"
    )
}

fn lift_block(
    ctx: &mut LiftCtx<'_>,
    blk: &BasicBlock,
    va_to_block: &FxHashMap<u64, usize>,
    _func_info: Option<&FunctionInfo>,
) -> LiftedBlock {
    let mut stmts = Vec::with_capacity(blk.insns.len());
    let mut reg_vals: FxHashMap<String, RegValue> = FxHashMap::default();
    let mut last_flags: Option<FlagState> = None;
    let mut branch_cond: Option<IrExpr> = None;
    let mut x86_pushed_args: Vec<IrExpr> = Vec::new();

    for insn in &blk.insns {
        let user_comment = ctx.annotations.comments.get(&insn.va).cloned();
        match ctx.arch {
            Architecture::AArch64 => {
                lift_a64_insn(
                    ctx,
                    insn,
                    user_comment,
                    &mut reg_vals,
                    &mut last_flags,
                    &mut branch_cond,
                    &mut stmts,
                );
            }
            Architecture::X86_64 | Architecture::X86 => {
                lift_x86_insn(
                    ctx,
                    insn,
                    user_comment,
                    &mut reg_vals,
                    &mut last_flags,
                    &mut branch_cond,
                    &mut x86_pushed_args,
                    &mut stmts,
                );
            }
            Architecture::Arm32 => {
                lift_arm32_insn(
                    ctx,
                    insn,
                    user_comment,
                    &mut reg_vals,
                    &mut last_flags,
                    &mut branch_cond,
                    &mut stmts,
                );
            }
            Architecture::Unknown(_) => {
                stmts.push(IrStmt::Comment {
                    va: insn.va,
                    text: format!("{} {}", insn.mnemonic, insn.operands),
                });
            }
        }
    }

    let _ = va_to_block;
    LiftedBlock {
        id: blk.id,
        start_va: blk.start_va,
        end_va: blk.end_va,
        stmts,
        succs: Vec::new(),
        preds: Vec::new(),
        branch_cond,
        true_target: None,
        false_target: None,
        uncond_target: None,
    }
}

fn parse_imm(s: &str) -> Option<i64> {
    let t = s.trim().trim_start_matches('#').trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        i64::from_str_radix(hex, 16).ok().map(|v| -v)
    } else {
        t.parse::<i64>().ok()
    }
}

fn split_operands(ops: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, ch) in ops.char_indices() {
        match ch {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = (depth - 1).max(0),
            ',' if depth == 0 => {
                parts.push(ops[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = ops[start..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn parse_bracket_mem(op: &str) -> Option<(String, Option<String>, i64)> {
    let inner = op.trim();
    let l = inner.find('[')?;
    let r = inner.rfind(']')?;
    if r <= l {
        return None;
    }
    let inside = &inner[l + 1..r];
    let parts = split_operands(inside);
    if parts.is_empty() {
        return None;
    }
    let base = parts[0].trim().to_ascii_lowercase();
    if parts.len() == 1 {
        return Some((base, None, 0));
    }
    if let Some(imm) = parse_imm(&parts[1]) {
        return Some((base, None, imm));
    }
    Some((base, Some(parts[1].trim().to_ascii_lowercase()), 0))
}

fn collect_call_args(
    ctx: &mut LiftCtx<'_>,
    reg_vals: &FxHashMap<String, RegValue>,
    max_args: usize,
) -> Vec<IrExpr> {
    let arg_regs: &[&str] = match ctx.arch {
        Architecture::AArch64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        Architecture::X86_64 => &["rcx", "rdx", "r8", "r9"],
        Architecture::Arm32 => &["r0", "r1", "r2", "r3"],
        _ => &[],
    };
    let mut last_present = 0usize;
    for (idx, r) in arg_regs.iter().take(max_args).enumerate() {
        if reg_vals.contains_key(*r) {
            last_present = idx + 1;
        }
    }
    let mut args = Vec::with_capacity(last_present);
    for r in arg_regs.iter().take(last_present) {
        if let Some(rv) = reg_vals.get(*r) {
            args.push(rv.expr.clone());
        } else {
            args.push(ctx.var_for_reg_read(r, reg_vals));
        }
    }
    args
}

fn clear_caller_saved(arch: &Architecture, reg_vals: &mut FxHashMap<String, RegValue>) {
    let volatile: &[&str] = match arch {
        Architecture::AArch64 => &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
            "x13", "x14", "x15", "x16", "x17",
        ],
        Architecture::X86_64 => &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "rsi", "rdi"],
        Architecture::X86 => &["eax", "ecx", "edx"],
        Architecture::Arm32 => &["r0", "r1", "r2", "r3", "r12"],
        Architecture::Unknown(_) => &[],
    };
    for r in volatile {
        reg_vals.remove(*r);
    }
}

fn cond_from_flags(cc: &str, flags: &Option<FlagState>) -> IrExpr {
    if let Some(f) = flags {
        let (lhs, rhs) = if f.is_test {
            (
                IrExpr::Binary {
                    op: "&",
                    lhs: Box::new(f.lhs.clone()),
                    rhs: Box::new(f.rhs.clone()),
                },
                IrExpr::Imm(0),
            )
        } else {
            (f.lhs.clone(), f.rhs.clone())
        };
        let op = match cc {
            "eq" | "e" | "z" => "==",
            "ne" | "nz" => "!=",
            "lt" | "l" | "lo" | "b" | "c" => "<",
            "le" | "ls" | "be" => "<=",
            "gt" | "g" | "hi" | "a" => ">",
            "ge" | "hs" | "ae" | "nc" => ">=",
            "mi" | "s" => "<",
            "pl" | "ns" => ">=",
            _ => "!=",
        };
        return IrExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        };
    }
    IrExpr::Var(format!("cond_{cc}"))
}

fn shallow_reg_expr(dst: &str, expr: &IrExpr) -> IrExpr {
    match expr {
        IrExpr::Var(_) | IrExpr::Imm(_) | IrExpr::UImm(_) | IrExpr::StrLit { .. } | IrExpr::Symbol { .. } => {
            expr.clone()
        }
        _ => IrExpr::Var(dst.to_string()),
    }
}

fn is_a64_callee_saved(reg: &str) -> bool {
    let r = reg.trim().to_ascii_lowercase();
    if let Some(num) = r.strip_prefix('x').or_else(|| r.strip_prefix('w')) {
        if let Ok(n) = num.parse::<u8>() {
            return (19..=30).contains(&n);
        }
    }
    if let Some(num) = r.strip_prefix('d') {
        if let Ok(n) = num.parse::<u8>() {
            return (8..=15).contains(&n);
        }
    }
    false
}

fn lift_a64_insn(
    ctx: &mut LiftCtx<'_>,
    insn: &Instruction,
    user_comment: Option<String>,
    reg_vals: &mut FxHashMap<String, RegValue>,
    last_flags: &mut Option<FlagState>,
    branch_cond: &mut Option<IrExpr>,
    stmts: &mut Vec<IrStmt>,
) {
    let mn = insn.mnemonic.to_ascii_lowercase();
    let ops = split_operands(&insn.operands);

    // Skip standard frame setup/teardown noise
    if (mn == "stp" || mn == "ldp") && insn.operands.contains("x29") && insn.operands.contains("x30") {
        return;
    }
    if (mn == "mov" || mn == "add")
        && ops.len() >= 2
        && ops[0].eq_ignore_ascii_case("x29")
        && ops[1].eq_ignore_ascii_case("sp")
    {
        return;
    }
    if (mn == "sub" || mn == "add") && ops.first().map(|s| s.eq_ignore_ascii_case("sp")).unwrap_or(false) {
        return;
    }
    if insn.kind == InsnKind::Nop {
        return;
    }

    match mn.as_str() {
        "ret" | "retaa" | "retab" => {
            let val = if ctx.writes_ret_reg {
                if let Some(rv) = reg_vals.get("x0") {
                    Some(rv.expr.clone())
                } else {
                    ctx.reg_to_var.get("x0").map(|v| IrExpr::Var(v.clone()))
                }
            } else {
                None
            };
            stmts.push(IrStmt::Return {
                va: insn.va,
                value: val,
                comment: user_comment,
            });
        }
        "bl" | "blr" | "blraa" | "blrab" => {
            let target = ctx.resolve_call_target(insn, reg_vals);
            let args = collect_call_args(ctx, reg_vals, 6);
            clear_caller_saved(ctx.arch, reg_vals);
            let res = ctx.var_for_reg_write("x0");
            reg_vals.insert(
                "x0".to_string(),
                RegValue {
                    expr: IrExpr::Var(res.clone()),
                    const_va: None,
                    adrp_page: None,
                },
            );
            stmts.push(IrStmt::CallStmt {
                va: insn.va,
                result: Some(res),
                target,
                args,
                comment: user_comment,
            });
        }
        "b" | "br" => {
            if let Some(t) = insn.branch_target {
                // Tail call if target is outside current function
                let is_tail_call = ctx
                    .analysis
                    .function_at(insn.va)
                    .map(|f| t < f.va || t >= f.end_va)
                    .unwrap_or(false);
                if is_tail_call {
                    ctx.writes_ret_reg = true;
                    let target = ctx.resolve_call_target(insn, reg_vals);
                    let args = collect_call_args(ctx, reg_vals, 6);
                    stmts.push(IrStmt::Return {
                        va: insn.va,
                        value: Some(IrExpr::Call { target, args }),
                        comment: user_comment,
                    });
                } else {
                    stmts.push(IrStmt::Jump {
                        va: insn.va,
                        target_va: t,
                    });
                }
            } else {
                ctx.writes_ret_reg = true;
                let target = ctx.resolve_call_target(insn, reg_vals);
                let args = collect_call_args(ctx, reg_vals, 4);
                stmts.push(IrStmt::Return {
                    va: insn.va,
                    value: Some(IrExpr::Call { target, args }),
                    comment: user_comment,
                });
            }
        }
        "cbz" | "cbnz" if ops.len() >= 2 => {
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            let op = if mn == "cbz" { "==" } else { "!=" };
            let cond = IrExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(IrExpr::Imm(0)),
            };
            *branch_cond = Some(cond.clone());
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    cond,
                    target_va: t,
                });
            }
        }
        "tbz" | "tbnz" if ops.len() >= 3 => {
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            let bit = parse_imm(&ops[1]).unwrap_or(0);
            let masked = IrExpr::Binary {
                op: "&",
                lhs: Box::new(lhs),
                rhs: Box::new(IrExpr::UImm(1u64 << (bit as u64 & 63))),
            };
            let op = if mn == "tbz" { "==" } else { "!=" };
            let cond = IrExpr::Binary {
                op,
                lhs: Box::new(masked),
                rhs: Box::new(IrExpr::Imm(0)),
            };
            *branch_cond = Some(cond.clone());
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    cond,
                    target_va: t,
                });
            }
        }
        _ if mn.starts_with("b.") => {
            let cc = mn.strip_prefix("b.").unwrap_or("ne");
            let cond = cond_from_flags(cc, last_flags);
            *branch_cond = Some(cond.clone());
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    cond,
                    target_va: t,
                });
            }
        }
        "adrp" if !ops.is_empty() => {
            let (canon, _) = ctx.canon_reg(&ops[0]);
            if let Some(page) = insn.mem_ref {
                let expr = IrExpr::UImm(page);
                reg_vals.insert(
                    canon,
                    RegValue {
                        expr,
                        const_va: Some(page),
                        adrp_page: Some(page),
                    },
                );
            }
        }
        "adr" if !ops.is_empty() => {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            if let Some(va) = insn.mem_ref {
                let expr = ctx.resolve_va_expr(va);
                reg_vals.insert(
                    canon,
                    RegValue {
                        expr: expr.clone(),
                        const_va: Some(va),
                        adrp_page: None,
                    },
                );
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    dst,
                    expr,
                    comment: user_comment,
                });
            }
        }
        "cmp" | "cmn" | "tst" if ops.len() >= 2 => {
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            let rhs = if let Some(imm) = parse_imm(&ops[1]) {
                IrExpr::Imm(imm)
            } else {
                ctx.var_for_reg_read(&ops[1], reg_vals)
            };
            *last_flags = Some(FlagState {
                lhs,
                rhs,
                is_test: mn == "tst",
            });
        }
        "mov" | "movz" | "movn" | "sxtw" | "uxtw" | "mvn" if ops.len() >= 2 => {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            let (expr, cva) = if let Some(imm) = parse_imm(&ops[1]) {
                let val = if mn == "movn" { !imm } else { imm };
                (IrExpr::Imm(val), Some(val as u64))
            } else {
                let src_e = ctx.var_for_reg_read(&ops[1], reg_vals);
                let e = match mn.as_str() {
                    "mvn" => IrExpr::Unary {
                        op: "~",
                        expr: Box::new(src_e),
                    },
                    "sxtw" => IrExpr::Cast {
                        ty: "__int64",
                        expr: Box::new(IrExpr::Cast {
                            ty: "int",
                            expr: Box::new(src_e),
                        }),
                    },
                    "uxtw" => IrExpr::Cast {
                        ty: "unsigned int",
                        expr: Box::new(src_e),
                    },
                    _ => src_e,
                };
                (e, None)
            };
            reg_vals.insert(
                canon,
                RegValue {
                    expr: shallow_reg_expr(&dst, &expr),
                    const_va: cva,
                    adrp_page: None,
                },
            );
            stmts.push(IrStmt::Assign {
                va: insn.va,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "movk" if ops.len() >= 2 => {
            let (canon, is32) = ctx.canon_reg(&ops[0]);
            let imm = parse_imm(&ops[1]).unwrap_or(0) as u64;
            let shift = ops
                .get(2)
                .and_then(|s| s.to_ascii_lowercase().strip_prefix("lsl").and_then(parse_imm))
                .unwrap_or(0) as u64;
            let prev = reg_vals.get(&canon).and_then(|rv| rv.const_va).unwrap_or(0);
            let mask = !(0xffffu64 << shift);
            let mut combined = (prev & mask) | ((imm & 0xffff) << shift);
            if is32 {
                combined &= 0xFFFF_FFFF;
            }
            let expr = IrExpr::UImm(combined);
            let dst = ctx.var_for_reg_write(&ops[0]);
            reg_vals.insert(
                canon,
                RegValue {
                    expr: expr.clone(),
                    const_va: Some(combined),
                    adrp_page: None,
                },
            );
            // Fold consecutive mov/movz + movk (+ movk) on the same variable into one assignment
            if let Some(IrStmt::Assign {
                dst: prev_dst,
                expr: prev_expr @ (IrExpr::Imm(_) | IrExpr::UImm(_)),
                ..
            }) = stmts.last_mut()
            {
                if *prev_dst == dst {
                    *prev_expr = expr;
                    return;
                }
            }
            stmts.push(IrStmt::Assign {
                va: insn.va,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "mul" | "lsl" | "lsr"
        | "asr" | "sdiv" | "udiv"
            if ops.len() >= 3 =>
        {
            let (src_canon, _) = ctx.canon_reg(&ops[1]);
            if mn == "add" {
                if let (Some(rv), Some(imm)) = (reg_vals.get(&src_canon).cloned(), parse_imm(&ops[2])) {
                    if let Some(page) = rv.adrp_page {
                        let va = page.wrapping_add_signed(imm);
                        let expr = ctx.resolve_va_expr(va);
                        let dst = ctx.var_for_reg_write(&ops[0]);
                        let (dst_canon, _) = ctx.canon_reg(&ops[0]);
                        reg_vals.insert(
                            dst_canon,
                            RegValue {
                                expr: expr.clone(),
                                const_va: Some(va),
                                adrp_page: None,
                            },
                        );
                        stmts.push(IrStmt::Assign {
                            va: insn.va,
                            dst,
                            expr,
                            comment: user_comment,
                        });
                        return;
                    }
                }
            }

            let lhs = ctx.var_for_reg_read(&ops[1], reg_vals);
            let rhs = if let Some(imm) = parse_imm(&ops[2]) {
                IrExpr::Imm(imm)
            } else {
                ctx.var_for_reg_read(&ops[2], reg_vals)
            };
            if mn.ends_with('s') {
                *last_flags = Some(FlagState {
                    lhs: lhs.clone(),
                    rhs: rhs.clone(),
                    is_test: mn == "ands",
                });
            }
            let sym = match mn.as_str() {
                "add" | "adds" => "+",
                "sub" | "subs" => "-",
                "and" | "ands" => "&",
                "orr" => "|",
                "eor" => "^",
                "mul" => "*",
                "sdiv" | "udiv" => "/",
                "lsl" => "<<",
                "lsr" | "asr" => ">>",
                _ => "+",
            };
            let expr = IrExpr::Binary {
                op: sym,
                lhs: Box::new(lhs.clone()),
                rhs: Box::new(rhs),
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(
                dst_canon,
                RegValue {
                    expr: IrExpr::Var(dst.clone()),
                    const_va: None,
                    adrp_page: None,
                },
            );
            stmts.push(IrStmt::Assign {
                va: insn.va,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "ldr" | "ldur" | "ldrb" | "ldurb" | "ldrh" | "ldurh" | "ldrsw" | "ldrsb" | "ldrsh"
            if ops.len() >= 2 =>
        {
            let (size, signed) = match mn.as_str() {
                "ldrb" | "ldurb" => (1, false),
                "ldrsb" => (1, true),
                "ldrh" | "ldurh" => (2, false),
                "ldrsh" => (2, true),
                "ldrsw" => (4, true),
                _ => {
                    if ops[0].to_ascii_lowercase().starts_with('w') {
                        (4, false)
                    } else {
                        (8, false)
                    }
                }
            };
            if let Some((base, _, _)) = parse_bracket_mem(&ops[1]) {
                if (base == "sp" || base == "x29") && is_a64_callee_saved(&ops[0]) {
                    return;
                }
            }
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            let expr = if let Some(va) = insn.mem_ref {
                let sym = ctx.resolve_va_expr(va);
                IrExpr::Deref {
                    ptr: Box::new(IrExpr::AddrOf(Box::new(sym))),
                    size,
                    signed,
                }
            } else if let Some((base, idx_reg, disp)) = parse_bracket_mem(&ops[1]) {
                if base == "sp" || base == "x29" {
                    let sname = ctx.var_for_stack(disp, size);
                    IrExpr::Var(sname)
                } else if let Some(rv) = reg_vals.get(&base).cloned() {
                    if let Some(page) = rv.adrp_page {
                        let va = page.wrapping_add_signed(disp);
                        let sym = ctx.resolve_va_expr(va);
                        if ctx.lookup.symbol_by_va.contains_key(&va) {
                            sym
                        } else {
                            IrExpr::Deref {
                                ptr: Box::new(IrExpr::AddrOf(Box::new(sym))),
                                size,
                                signed,
                            }
                        }
                    } else {
                        let ptr = build_ptr_expr(ctx, &base, idx_reg.as_deref(), disp, reg_vals);
                        IrExpr::Deref {
                            ptr: Box::new(ptr),
                            size,
                            signed,
                        }
                    }
                } else {
                    let ptr = build_ptr_expr(ctx, &base, idx_reg.as_deref(), disp, reg_vals);
                    IrExpr::Deref {
                        ptr: Box::new(ptr),
                        size,
                        signed,
                    }
                }
            } else {
                IrExpr::Var(ops[1].clone())
            };
            reg_vals.insert(
                dst_canon,
                RegValue {
                    expr: shallow_reg_expr(&dst, &expr),
                    const_va: None,
                    adrp_page: None,
                },
            );
            stmts.push(IrStmt::Assign {
                va: insn.va,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "str" | "stur" | "strb" | "sturb" | "strh" | "sturh" if ops.len() >= 2 => {
            let size = match mn.as_str() {
                "strb" | "sturb" => 1,
                "strh" | "sturh" => 2,
                _ => {
                    if ops[0].to_ascii_lowercase().starts_with('w') {
                        4
                    } else {
                        8
                    }
                }
            };
            let val = if let Some((base, _, _)) = parse_bracket_mem(&ops[1]) {
                if (base == "sp" || base == "x29") && is_a64_callee_saved(&ops[0]) {
                    return;
                }
                ctx.var_for_reg_read(&ops[0], reg_vals)
            } else {
                ctx.var_for_reg_read(&ops[0], reg_vals)
            };
            if let Some((base, idx_reg, disp)) = parse_bracket_mem(&ops[1]) {
                if base == "sp" || base == "x29" {
                    let sname = ctx.var_for_stack(disp, size);
                    stmts.push(IrStmt::Assign {
                        va: insn.va,
                        dst: sname,
                        expr: val,
                        comment: user_comment,
                    });
                } else {
                    let ptr = build_ptr_expr(ctx, &base, idx_reg.as_deref(), disp, reg_vals);
                    stmts.push(IrStmt::Store {
                        va: insn.va,
                        ptr,
                        size,
                        value: val,
                        comment: user_comment,
                    });
                }
            }
        }
        "stp" | "ldp" if ops.len() >= 3 => {
            let is_load = mn == "ldp";
            let size = if ops[0].to_ascii_lowercase().starts_with('w') { 4 } else { 8 };
            if let Some((base, _, disp)) = parse_bracket_mem(&ops[2]) {
                if (base == "sp" || base == "x29")
                    && (is_a64_callee_saved(&ops[0]) || is_a64_callee_saved(&ops[1]))
                {
                    return;
                }
                for (slot, r) in [(&ops[0], disp), (&ops[1], disp + size as i64)] {
                    if is_load {
                        let dst = ctx.var_for_reg_write(r_name(slot));
                        let expr = if base == "sp" || base == "x29" {
                            IrExpr::Var(ctx.var_for_stack(r, size))
                        } else {
                            let ptr = build_ptr_expr(ctx, &base, None, r, reg_vals);
                            IrExpr::Deref {
                                ptr: Box::new(ptr),
                                size,
                                signed: false,
                            }
                        };
                        stmts.push(IrStmt::Assign {
                            va: insn.va,
                            dst,
                            expr,
                            comment: None,
                        });
                    } else {
                        let val = ctx.var_for_reg_read(r_name(slot), reg_vals);
                        if base == "sp" || base == "x29" {
                            let sname = ctx.var_for_stack(r, size);
                            stmts.push(IrStmt::Assign {
                                va: insn.va,
                                dst: sname,
                                expr: val,
                                comment: None,
                            });
                        } else {
                            let ptr = build_ptr_expr(ctx, &base, None, r, reg_vals);
                            stmts.push(IrStmt::Store {
                                va: insn.va,
                                ptr,
                                size,
                                value: val,
                                comment: None,
                            });
                        }
                    }
                }
            }
        }
        "cset" if ops.len() >= 2 => {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let cond = cond_from_flags(&ops[1].to_ascii_lowercase(), last_flags);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                dst,
                expr: cond,
                comment: user_comment,
            });
        }
        _ => {
            if let Some(c) = user_comment {
                stmts.push(IrStmt::Comment { va: insn.va, text: c });
            }
        }
    }
}

fn r_name(s: &str) -> &str {
    s.trim()
}

fn build_ptr_expr(
    ctx: &mut LiftCtx<'_>,
    base: &str,
    idx_reg: Option<&str>,
    disp: i64,
    reg_vals: &FxHashMap<String, RegValue>,
) -> IrExpr {
    let mut ptr = ctx.var_for_reg_read(base, reg_vals);
    if let Some(idx) = idx_reg {
        let idx_e = ctx.var_for_reg_read(idx, reg_vals);
        ptr = IrExpr::Binary {
            op: "+",
            lhs: Box::new(ptr),
            rhs: Box::new(idx_e),
        };
    }
    if disp != 0 {
        let op = if disp > 0 { "+" } else { "-" };
        ptr = IrExpr::Binary {
            op,
            lhs: Box::new(ptr),
            rhs: Box::new(IrExpr::UImm(disp.unsigned_abs())),
        };
    }
    ptr
}

fn is_x86_callee_saved(op: &str) -> bool {
    matches!(
        op.trim().to_ascii_lowercase().as_str(),
        "rbx" | "rbp" | "rsi" | "rdi" | "r12" | "r13" | "r14" | "r15"
            | "ebx" | "ebp" | "esi" | "edi"
    )
}

fn lift_x86_insn(
    ctx: &mut LiftCtx<'_>,
    insn: &Instruction,
    user_comment: Option<String>,
    reg_vals: &mut FxHashMap<String, RegValue>,
    last_flags: &mut Option<FlagState>,
    branch_cond: &mut Option<IrExpr>,
    x86_pushed_args: &mut Vec<IrExpr>,
    stmts: &mut Vec<IrStmt>,
) {
    let mn = insn.mnemonic.to_ascii_lowercase();
    let ops = split_operands(&insn.operands);

    if insn.kind == InsnKind::Nop {
        return;
    }
    if (mn == "push" || mn == "pop")
        && ops.first().map(|s| is_x86_callee_saved(s)).unwrap_or(false)
    {
        return;
    }
    if mn == "push" && matches!(ctx.arch, Architecture::X86) && !ops.is_empty() {
        let arg = read_x86_operand(ctx, &ops[0], insn.mem_ref, reg_vals);
        x86_pushed_args.push(arg);
        return;
    }
    if mn == "mov" && ops.len() == 2 && ops[0].eq_ignore_ascii_case(&ops[1]) {
        return;
    }
    if mn == "mov"
        && ops.len() == 2
        && ((ops[0].eq_ignore_ascii_case("rbp") && ops[1].eq_ignore_ascii_case("rsp"))
            || (ops[0].eq_ignore_ascii_case("ebp") && ops[1].eq_ignore_ascii_case("esp")))
    {
        return;
    }
    if (mn == "sub" || mn == "add")
        && ops
            .first()
            .map(|s| s.eq_ignore_ascii_case("rsp") || s.eq_ignore_ascii_case("esp"))
            .unwrap_or(false)
    {
        if mn == "add" && matches!(ctx.arch, Architecture::X86) {
            x86_pushed_args.clear();
        }
        return;
    }

    match mn.as_str() {
        "ret" | "retn" => {
            let ret_reg = if matches!(ctx.arch, Architecture::X86_64) { "rax" } else { "eax" };
            let val = if ctx.writes_ret_reg {
                reg_vals
                    .get(ret_reg)
                    .map(|rv| rv.expr.clone())
                    .or_else(|| ctx.reg_to_var.get(ret_reg).map(|v| IrExpr::Var(v.clone())))
            } else {
                None
            };
            stmts.push(IrStmt::Return {
                va: insn.va,
                value: val,
                comment: user_comment,
            });
        }
        "call" => {
            let target = ctx.resolve_call_target(insn, reg_vals);
            let args = if matches!(ctx.arch, Architecture::X86) && !x86_pushed_args.is_empty() {
                let mut a = Vec::new();
                while let Some(arg) = x86_pushed_args.pop() {
                    a.push(arg);
                    if a.len() >= 8 {
                        break;
                    }
                }
                x86_pushed_args.clear();
                a
            } else {
                collect_call_args(ctx, reg_vals, 4)
            };
            clear_caller_saved(ctx.arch, reg_vals);
            let ret_reg = if matches!(ctx.arch, Architecture::X86_64) { "rax" } else { "eax" };
            let res = ctx.var_for_reg_write(ret_reg);
            reg_vals.insert(
                ret_reg.to_string(),
                RegValue {
                    expr: IrExpr::Var(res.clone()),
                    const_va: None,
                    adrp_page: None,
                },
            );
            stmts.push(IrStmt::CallStmt {
                va: insn.va,
                result: Some(res),
                target,
                args,
                comment: user_comment,
            });
        }
        "jmp" => {
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::Jump {
                    va: insn.va,
                    target_va: t,
                });
            }
        }
        _ if mn.starts_with('j') => {
            let cc = mn.strip_prefix('j').unwrap_or("ne");
            let cond = cond_from_flags(cc, last_flags);
            *branch_cond = Some(cond.clone());
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    cond,
                    target_va: t,
                });
            }
        }
        "cmp" | "test" if ops.len() >= 2 => {
            let lhs = read_x86_operand(ctx, &ops[0], insn.mem_ref, reg_vals);
            let rhs = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            *last_flags = Some(FlagState {
                lhs,
                rhs,
                is_test: mn == "test",
            });
        }
        "lea" if ops.len() >= 2 => {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            let (expr, cva) = if let Some(va) = insn.mem_ref {
                (ctx.resolve_va_expr(va), Some(va))
            } else {
                (read_x86_operand(ctx, &ops[1], None, reg_vals), None)
            };
            reg_vals.insert(
                canon,
                RegValue {
                    expr: shallow_reg_expr(&dst, &expr),
                    const_va: cva,
                    adrp_page: None,
                },
            );
            stmts.push(IrStmt::Assign {
                va: insn.va,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "mov" | "movzx" | "movsx" | "movsxd" if ops.len() >= 2 => {
            let src = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            if ops[0].contains('[') {
                let ptr = parse_x86_mem_ptr(ctx, &ops[0], insn.mem_ref, reg_vals);
                let sz = x86_op_size(&ops[0], ctx.arch);
                stmts.push(IrStmt::Store {
                    va: insn.va,
                    ptr,
                    size: sz,
                    value: src,
                    comment: user_comment,
                });
            } else {
                let dst = ctx.var_for_reg_write(&ops[0]);
                let (canon, _) = ctx.canon_reg(&ops[0]);
                reg_vals.insert(
                    canon,
                    RegValue {
                        expr: shallow_reg_expr(&dst, &src),
                        const_va: None,
                        adrp_page: None,
                    },
                );
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    dst,
                    expr: src,
                    comment: user_comment,
                });
            }
        }
        "xor" if ops.len() >= 2 && ops[0].eq_ignore_ascii_case(&ops[1]) => {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(
                canon,
                RegValue {
                    expr: IrExpr::Imm(0),
                    const_va: Some(0),
                    adrp_page: None,
                },
            );
            stmts.push(IrStmt::Assign {
                va: insn.va,
                dst,
                expr: IrExpr::Imm(0),
                comment: user_comment,
            });
        }
        "add" | "sub" | "and" | "or" | "xor" | "shl" | "shr" | "sar" | "imul" if ops.len() >= 2 => {
            let lhs = read_x86_operand(ctx, &ops[0], None, reg_vals);
            let rhs = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            let sym = match mn.as_str() {
                "add" => "+",
                "sub" => "-",
                "and" => "&",
                "or" => "|",
                "xor" => "^",
                "shl" => "<<",
                "shr" | "sar" => ">>",
                "imul" => "*",
                _ => "+",
            };
            let expr = IrExpr::Binary {
                op: sym,
                lhs: Box::new(lhs.clone()),
                rhs: Box::new(rhs),
            };
            if !ops[0].contains('[') {
                let dst = ctx.var_for_reg_write(&ops[0]);
                let (canon, _) = ctx.canon_reg(&ops[0]);
                *last_flags = Some(FlagState {
                    lhs: IrExpr::Var(dst.clone()),
                    rhs: IrExpr::Imm(0),
                    is_test: false,
                });
                reg_vals.insert(
                    canon,
                    RegValue {
                        expr: IrExpr::Var(dst.clone()),
                        const_va: None,
                        adrp_page: None,
                    },
                );
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    dst,
                    expr,
                    comment: user_comment,
                });
            } else {
                *last_flags = Some(FlagState {
                    lhs,
                    rhs: IrExpr::Imm(0),
                    is_test: false,
                });
            }
        }
        _ => {
            if let Some(c) = user_comment {
                stmts.push(IrStmt::Comment { va: insn.va, text: c });
            }
        }
    }
}

fn x86_op_size(op: &str, arch: &Architecture) -> u8 {
    let low = op.to_ascii_lowercase();
    if low.contains("byte ptr") {
        1
    } else if low.contains("word ptr") && !low.contains("dword") && !low.contains("qword") {
        2
    } else if low.contains("dword ptr") {
        4
    } else if low.contains("qword ptr") {
        8
    } else if matches!(arch, Architecture::X86) {
        4
    } else {
        8
    }
}

fn parse_x86_mem_ptr(
    ctx: &mut LiftCtx<'_>,
    op: &str,
    mem_ref: Option<u64>,
    reg_vals: &FxHashMap<String, RegValue>,
) -> IrExpr {
    if let Some(va) = mem_ref {
        return IrExpr::AddrOf(Box::new(ctx.resolve_va_expr(va)));
    }
    if let (Some(l), Some(r)) = (op.find('['), op.rfind(']')) {
        let raw_inner = op[l + 1..r].trim();
        let norm = raw_inner
            .replace('+', " + ")
            .replace('-', " - ")
            .replace('*', " * ");
        let tokens: Vec<&str> = norm.split_whitespace().collect();
        if !tokens.is_empty() {
            if tokens.len() == 1 {
                if let Some(imm) = parse_imm(tokens[0]) {
                    return IrExpr::UImm(imm as u64);
                }
            }
            let base = tokens[0].to_ascii_lowercase();
            let mut expr = if base == "rbp" || base == "rsp" || base == "ebp" || base == "esp" {
                let disp = tokens
                    .get(2)
                    .and_then(|d| parse_imm(d))
                    .map(|d| if tokens.get(1) == Some(&"-") { -d } else { d })
                    .unwrap_or(0);
                if matches!(ctx.arch, Architecture::X86) && base == "ebp" && disp >= 8 && (disp - 8) % 4 == 0 {
                    let pidx = ((disp - 8) / 4) as usize + 1;
                    return IrExpr::AddrOf(Box::new(IrExpr::Var(ctx.var_for_stack_param(pidx))));
                }
                return IrExpr::AddrOf(Box::new(IrExpr::Var(
                    ctx.var_for_stack(disp, x86_op_size(op, ctx.arch)),
                )));
            } else {
                ctx.var_for_reg_read(&base, reg_vals)
            };
            if tokens.len() >= 3 {
                if let Some(imm) = parse_imm(tokens[2]) {
                    let sym = if tokens[1] == "-" { "-" } else { "+" };
                    expr = IrExpr::Binary {
                        op: sym,
                        lhs: Box::new(expr),
                        rhs: Box::new(IrExpr::Imm(imm)),
                    };
                }
            }
            return expr;
        }
    }
    IrExpr::Var("mem".to_string())
}

fn read_x86_operand(
    ctx: &mut LiftCtx<'_>,
    op: &str,
    mem_ref: Option<u64>,
    reg_vals: &FxHashMap<String, RegValue>,
) -> IrExpr {
    let t = op.trim();
    if let Some(imm) = parse_imm(t) {
        return IrExpr::Imm(imm);
    }
    if t.contains('[') {
        if let Some(va) = mem_ref {
            return ctx.resolve_va_expr(va);
        }
        let ptr = parse_x86_mem_ptr(ctx, t, None, reg_vals);
        return IrExpr::Deref {
            ptr: Box::new(ptr),
            size: x86_op_size(t, ctx.arch),
            signed: false,
        };
    }
    ctx.var_for_reg_read(t, reg_vals)
}

fn lift_arm32_insn(
    ctx: &mut LiftCtx<'_>,
    insn: &Instruction,
    user_comment: Option<String>,
    reg_vals: &mut FxHashMap<String, RegValue>,
    last_flags: &mut Option<FlagState>,
    branch_cond: &mut Option<IrExpr>,
    stmts: &mut Vec<IrStmt>,
) {
    let mn = insn.mnemonic.to_ascii_lowercase();
    let ops = split_operands(&insn.operands);
    if insn.kind == InsnKind::Return {
        let val = if ctx.writes_ret_reg {
            reg_vals
                .get("r0")
                .map(|rv| rv.expr.clone())
                .or_else(|| ctx.reg_to_var.get("r0").map(|v| IrExpr::Var(v.clone())))
        } else {
            None
        };
        stmts.push(IrStmt::Return {
            va: insn.va,
            value: val,
            comment: user_comment,
        });
        return;
    }
    if insn.kind == InsnKind::Call {
        let target = ctx.resolve_call_target(insn, reg_vals);
        let args = collect_call_args(ctx, reg_vals, 4);
        clear_caller_saved(ctx.arch, reg_vals);
        let res = ctx.var_for_reg_write("r0");
        stmts.push(IrStmt::CallStmt {
            va: insn.va,
            result: Some(res),
            target,
            args,
            comment: user_comment,
        });
        return;
    }
    if insn.kind == InsnKind::CondBranch {
        let cc = mn.trim_start_matches('b');
        let cond = cond_from_flags(cc, last_flags);
        *branch_cond = Some(cond.clone());
        if let Some(t) = insn.branch_target {
            stmts.push(IrStmt::CondJump {
                va: insn.va,
                cond,
                target_va: t,
            });
        }
        return;
    }
    if insn.kind == InsnKind::Branch {
        if let Some(t) = insn.branch_target {
            stmts.push(IrStmt::Jump {
                va: insn.va,
                target_va: t,
            });
        }
        return;
    }
    if (mn == "cmp" || mn == "tst") && ops.len() >= 2 {
        let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
        let rhs = parse_imm(&ops[1])
            .map(IrExpr::Imm)
            .unwrap_or_else(|| ctx.var_for_reg_read(&ops[1], reg_vals));
        *last_flags = Some(FlagState {
            lhs,
            rhs,
            is_test: mn == "tst",
        });
        return;
    }
    if mn == "mov" && ops.len() == 2 && ops[0].eq_ignore_ascii_case(&ops[1]) {
        return;
    }
    if mn == "mov" && ops.len() >= 2 {
        let dst = ctx.var_for_reg_write(&ops[0]);
        let expr = parse_imm(&ops[1])
            .map(IrExpr::Imm)
            .unwrap_or_else(|| ctx.var_for_reg_read(&ops[1], reg_vals));
        stmts.push(IrStmt::Assign {
            va: insn.va,
            dst,
            expr,
            comment: user_comment,
        });
        return;
    }
    if let Some(c) = user_comment {
        stmts.push(IrStmt::Comment { va: insn.va, text: c });
    }
}
